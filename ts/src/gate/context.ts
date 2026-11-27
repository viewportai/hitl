/**
 * The gate's shared state and services: options, store, clock, ids, channels and approvers, policy resolution per
 * tenant, the receipt log, logging and error reporting, the store IO wrapper, and background task tracking.
 * Created once by the Gate constructor and handed to every component.
 */
import {
  type Clock,
  type IdGenerator,
  isoTimestamp,
  jcsDigest,
  parseDuration,
  systemClock,
  UlidIds,
} from "@viewportai/core";
import type { Approver } from "../approvers/index.js";
import type { Channel } from "../channel/types.js";
import { env as envVar } from "../channel/util.js";
import { CONSOLE_URL_ENV, consoleChannel } from "../console/index.js";
import { HitlError, PolicyError } from "../errors.js";
import { initOtel, type SpanLike } from "../otel.js";
import { lintPolicy } from "../policy/lint.js";
import { Policy, type PolicyInput } from "../policy/policy.js";
import { type ReceiptEntry, ReceiptLog } from "../receipts/chain.js";
import { FileReceipts } from "../receipts/file.js";
import { terminalChannel } from "../runtime.js";
import { currentFake, FAKE_SCOPE, type FakeScope } from "../scope.js";
import { MemoryStore } from "../store/memory.js";
import type { HitlStore, ReceiptStore } from "../store/types.js";
import type { Approval } from "../types.js";
import { isPlainObject, sleepOn } from "../util.js";
import {
  DEFAULT_RESERVATION_TTL,
  DEFAULT_TIMEOUT,
  type Env,
  errorType,
  PolicyUnavailable,
  ReceiptFailure,
  StoreFailure,
  TIMED_OUT,
} from "./internals.js";
import {
  type AuthorizeOptions,
  type GateOptions,
  isPolicyDocument,
  type Logger,
  type PolicyResolver,
  type Scorer,
} from "./options.js";
import { Redaction } from "./redaction.js";

export class IdentityUnavailable extends Error {}

/** What one authorize call threads through the gate's steps. Internal: never part of the public options. */
export interface CallOptions extends AuthorizeOptions {
  wait: boolean;
  /** The authorize span: approvals store its traceparent, and resumed calls link to it. */
  span?: SpanLike;
  /** The host passed the execution key (a durable, re-entrant identity) rather than the gate deriving it. */
  explicitKey?: boolean;
  /** Attempts so far to reserve limits after a concurrent update. */
  limitTries?: number;
}

/** Placeholder for calls that never evaluate (a resolver gate before resolution): denies everything. */
export const NO_POLICY = Policy.fromObject({ default: "deny" });
export class GateContext {
  /** The single policy; null when `policyResolver` resolves one per tenant. */
  policyValue: Policy | null;
  /** Resolved policies by content key (Policy digest, document JCS digest, path), never by tenant. */
  readonly policyCache = new Map<string, Policy>();
  /** The last policy resolved per tenant, for the synchronous `request()` only. */
  readonly lastResolved = new Map<string | null, Policy>();
  readonly policyInput: PolicyInput | undefined;
  readonly options: GateOptions;
  readonly store: HitlStore;
  readonly baseClock: Clock;
  readonly ids: IdGenerator;
  readonly channelMap: Map<string, Channel>;
  readonly approverMap: Map<string, Approver>;
  readonly scorerMap = new Map<string, Scorer>();
  readonly receiptLog: ReceiptLog | null;
  readonly decidedHooks = new Set<(approval: Approval) => void | Promise<void>>();
  readonly defaultTimeoutMs: number;
  readonly reservationTtlMs: number;
  readonly executionLeaseMs: number;
  readonly warned = new Set<string>();
  /** Redaction keys and the redaction of stored and shown args. */
  readonly redaction: Redaction;
  /** Gated actions (by call id) whose outcome was already reported, bounded. */
  readonly observed = new Set<string>();
  constructor(first?: PolicyInput | GateOptions, second?: Omit<GateOptions, "policy">) {
    let options: GateOptions;
    if (first === undefined) options = { ...second };
    else if (typeof first === "string" || Array.isArray(first) || first instanceof Policy) {
      options = { ...second, policy: first as PolicyInput };
    } else if (isPlainObject(first) && isPolicyDocument(first)) options = { ...second, policy: first };
    else if (isPlainObject(first)) options = { ...(first as GateOptions), ...second };
    else
      throw new HitlError("hitl.gate_options", "new Gate() takes a policy (path, list, document, Policy) or options");
    this.options = options;
    this.policyInput = options.policy;
    this.store = options.store ?? new MemoryStore();
    this.baseClock = options.clock ?? systemClock;
    this.ids = options.ids ?? new UlidIds({ clock: this.baseClock });
    this.channelMap = new Map((options.channels ?? []).map((c) => [c.name, c]));
    this.approverMap = new Map(
      Array.isArray(options.approvers)
        ? (options.approvers as readonly Approver[]).map((a) => [a.name, a])
        : Object.entries((options.approvers ?? {}) as Record<string, Approver>),
    );
    for (const [name, fn] of Object.entries(options.scorers ?? {})) this.scorerMap.set(name, fn);
    if (options.onDecided) this.decidedHooks.add(options.onDecided);
    this.defaultTimeoutMs = parseDuration(options.defaultTimeout ?? DEFAULT_TIMEOUT);
    this.reservationTtlMs = parseDuration(options.reservationTtl ?? DEFAULT_RESERVATION_TTL);
    this.executionLeaseMs = parseDuration(options.executionLease ?? "5m");
    this.redaction = new Redaction(options, this.store, (level, message, fields) => this.log(level, message, fields));
    this.receiptLog = this.makeReceipts(options.receipts);
    if (options.policyResolver && options.policy !== undefined)
      throw new HitlError("hitl.gate_options", "pass policy or policyResolver, not both");
    this.policyValue = options.policyResolver ? null : this.loadPolicy();
    void initOtel();
  }

  makeReceipts(r: GateOptions["receipts"]): ReceiptLog | null {
    if (r === undefined || r === false) return null;
    const store: ReceiptStore | undefined =
      r === true ? this.store.receipts : typeof r === "string" ? new FileReceipts(r) : r;
    if (!store)
      throw new HitlError(
        "hitl.receipts_unavailable",
        `store "${this.store.name}" has no receipts; pass a path or a ReceiptStore`,
      );
    return new ReceiptLog(
      store,
      () => this.ids.next("rcp"),
      () => isoTimestamp(this.baseClock.now()),
      { sleep: (ms) => sleepOn(this.baseClock, ms) },
    );
  }

  loadPolicy(): Policy {
    return this.buildPolicy(this.policyInput);
  }

  /** Load and validate any policy input with the gate's options (approvers, scorers, reviewer). */
  buildPolicy(input: PolicyInput | undefined): Policy {
    const opts = {
      ...(this.options.default !== undefined ? { default: this.options.default } : {}),
      knownApprovers: this.approverMap.keys(),
      ...(this.options.scorers !== undefined ? { knownScorers: this.scorerMap.keys() } : {}),
    };
    const policy = input instanceof Policy ? input : Policy.from(input, opts);
    this.checkSharedSecrets(policy);
    if (!this.options.reviewer) {
      const missing = [...policy.approvers.values()].filter((a) => a.permission !== undefined);
      if (missing.length > 0) {
        throw new PolicyError(
          missing.map((a) => ({
            path: `approvers.${a.name}.members.permission`,
            code: "reviewer_required",
            message: `members: { permission: "${a.permission}" } needs a reviewer: new Gate({ reviewer })`,
            ...(a.source ?? {}),
          })),
        );
      }
    }
    return policy;
  }

  /** A quorum over a shared-secret webhook channel can never be met by distinct people: a load error. */
  checkSharedSecrets(policy: Policy): void {
    const kinds = Object.fromEntries([...this.channelMap.values()].map((c) => [c.name, c.kind ?? ""]));
    const defaultChannel = this.defaultChannelName();
    const errors = lintPolicy(policy, {
      channelKinds: kinds,
      ...(defaultChannel !== undefined ? { defaultChannel } : {}),
    }).filter((f) => f.code === "shared_secret_quorum");
    if (errors.length > 0)
      throw new PolicyError(
        errors.map((f) => ({
          path: f.path,
          code: f.code,
          message: f.message,
          ...(f.file !== undefined ? { file: f.file } : {}),
          ...(f.line !== undefined ? { line: f.line } : {}),
          ...(f.column !== undefined ? { column: f.column } : {}),
        })),
      );
  }

  /** The gate's clock (the fake clock inside `fakeApprovals`). Adapters time their own waits on it. */
  get clock(): Clock {
    return this.env().clock;
  }

  /** Scopes whose invariant history was lost in this process. */
  readonly taintedScopes = new Set<string>();

  /** The approval timeout used when neither the rule nor the approver sets one (`defaultTimeout`), in ms. */
  get approvalTimeoutMs(): number {
    return this.defaultTimeoutMs;
  }

  /** The loaded policy. A gate with `policyResolver` has one per tenant: use `policyFor(tenant)`. */
  get policy(): Policy {
    if (!this.policyValue)
      throw new HitlError("hitl.policy_resolver", "This gate resolves a policy per tenant: use gate.policyFor(tenant)");
    return this.policyValue;
  }

  /** The policy in force for `tenant` (resolved and cached when the gate has a `policyResolver`). */
  async policyFor(tenant: string | null = null): Promise<Policy> {
    if (this.policyValue) return this.policyValue;
    return this.resolvePolicy(tenant, this.env().clock);
  }

  /** Call the resolver (with a timeout on the clock), then reuse a cached parse by content. Throws PolicyUnavailable. */
  async resolvePolicy(tenant: string | null, clock: Clock): Promise<Policy> {
    const resolver = this.options.policyResolver as PolicyResolver;
    let input: PolicyInput;
    const stop = new AbortController();
    try {
      const timedOut = sleepOn(clock, this.options.policyResolverTimeoutMs ?? 5000, stop.signal).then(
        () => TIMED_OUT,
        () => TIMED_OUT,
      );
      const v = await Promise.race([Promise.resolve().then(() => resolver(tenant)), timedOut]);
      if (v === TIMED_OUT) throw new HitlError("hitl.policy_unavailable", "the policy resolver timed out");
      input = v as PolicyInput;
    } catch (e) {
      throw new PolicyUnavailable(tenant, e);
    } finally {
      stop.abort();
    }
    let key: string | undefined;
    try {
      key =
        input instanceof Policy
          ? `policy:${input.digest}`
          : typeof input === "string" || Array.isArray(input)
            ? `path:${JSON.stringify(input)}`
            : isPlainObject(input)
              ? `doc:${jcsDigest(input)}`
              : undefined;
    } catch {
      key = undefined;
    }
    if (key === undefined && !(input instanceof Policy) && !isPlainObject(input))
      throw new PolicyUnavailable(
        tenant,
        new Error("the policy resolver returned neither a Policy, a path nor a document"),
      );
    let policy = key !== undefined ? this.policyCache.get(key) : undefined;
    if (!policy) {
      try {
        policy = this.buildPolicy(input);
      } catch (e) {
        throw new PolicyUnavailable(tenant, e);
      }
      if (key !== undefined) {
        if (this.policyCache.size >= 256) this.policyCache.delete(this.policyCache.keys().next().value as string);
        this.policyCache.set(key, policy);
      }
    }
    if (this.lastResolved.size >= 4096) this.lastResolved.delete(this.lastResolved.keys().next().value as string);
    this.lastResolved.set(tenant, policy);
    return policy;
  }

  /** The environment with the policy for `tenant`. Throws PolicyUnavailable when the resolver fails. */
  async envFor(tenant: string | null): Promise<Env> {
    const base = this.env();
    if (this.policyValue) return base;
    return { ...base, policy: await this.resolvePolicy(tenant, base.clock), tenant };
  }

  policyUnavailable(e: PolicyUnavailable): HitlError {
    const err = new HitlError("hitl.policy_unavailable", e.message, {
      cause: e.cause,
      details: { tenant: e.tenant },
    });
    this.reportError(err);
    return err;
  }

  /** Channels by name. */
  get channels(): ReadonlyMap<string, Channel> {
    return this.channelMap;
  }

  // ---------------------------------------------------------------- environment

  env(): Env {
    const fake = (this.options as { [FAKE_SCOPE]?: FakeScope })[FAKE_SCOPE] ?? currentFake();
    const policy = this.policyValue ?? NO_POLICY;
    if (fake) return { store: fake.store, clock: fake.clock, receipts: null, fake, policy };
    return { store: this.store, clock: this.baseClock, receipts: this.receiptLog, fake: undefined, policy };
  }

  log(level: keyof Logger, message: string, fields?: Record<string, unknown>): void {
    try {
      this.options.logger?.[level]?.(message, fields);
    } catch {
      // A broken logger must never change an outcome.
    }
  }

  reportError(error: HitlError): void {
    this.log("error", error.message, { code: error.code });
    try {
      this.options.onError?.(error);
    } catch {
      // ignored: hooks cannot change outcomes
    }
  }

  async io<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      throw new StoreFailure(e);
    }
  }

  async receipt(env: Env, entry: ReceiptEntry, required: boolean): Promise<void> {
    if (!env.receipts) return;
    try {
      await env.receipts.append(entry);
    } catch (e) {
      const err = new HitlError("hitl.receipt_failed", `Could not write a ${entry.kind} receipt`, { cause: e });
      this.reportError(err);
      if (required && (this.options.receiptsRequired ?? true)) throw new ReceiptFailure(e);
    }
  }

  /** The Console channel built from `VIEWPORT_HITL_CONSOLE_URL` when no channels are configured. */
  implicitConsole: Channel | undefined;
  terminalCache: Channel | null | undefined;
  terminal(): Channel | undefined {
    if (this.terminalCache === undefined) this.terminalCache = terminalChannel();
    return this.terminalCache ?? undefined;
  }

  /**
   * The Console channel from `VIEWPORT_HITL_CONSOLE_URL`, only for a gate configured with no channels in code (an
   * env var never overrides code). A broken setting is reported and yields none (fail closed).
   */
  consoleFromEnv(): Channel | undefined {
    if (this.channelMap.size > 0 || envVar(CONSOLE_URL_ENV) === undefined) return undefined;
    if (this.implicitConsole === undefined) {
      try {
        this.implicitConsole = consoleChannel();
      } catch (e) {
        this.reportError(
          e instanceof HitlError ? e : new HitlError("hitl.channel_config", "console channel", { cause: e }),
        );
        return undefined;
      }
    }
    return this.implicitConsole;
  }

  /** A channel by name: configured ones, then the implicit Console channel. */
  channelNamed(name: string): Channel | undefined {
    return this.channelMap.get(name) ?? (this.implicitConsole?.name === name ? this.implicitConsole : undefined);
  }

  defaultChannel(): Channel | undefined {
    const named = this.options.defaultChannel;
    if (named !== undefined)
      return (
        this.channelMap.get(named) ??
        (named === "terminal" ? this.terminal() : named === "console" ? this.consoleFromEnv() : undefined)
      );
    // No channels in code: Console from the environment, then the terminal on a TTY, else none (hitl.no_approver).
    if (this.channelMap.size === 0) return this.consoleFromEnv() ?? this.terminal();
    const term = this.channelMap.get("terminal") ?? this.terminal();
    if (term) return term;
    const all = [...this.channelMap.values()].filter((c) => c.deliver || c.prompt);
    return all.length === 1 ? all[0] : undefined;
  }

  defaultChannelName(): string | undefined {
    return this.defaultChannel()?.name;
  }

  readonly background = new Set<Promise<void>>();
  /** In-process responds still writing receipts, by approval id (see `respondIn`). */
  readonly inflight = new Map<string, Set<Promise<void>>>();

  /** Mark receipts for `id` as being written; call the returned function when they are (idempotent). */
  recording(id: string): () => void {
    let resolve: () => void = () => {};
    const p = new Promise<void>((r) => {
      resolve = r;
    });
    const set = this.inflight.get(id) ?? new Set();
    set.add(p);
    this.inflight.set(id, set);
    return () => {
      resolve();
      set.delete(p);
      if (set.size === 0 && this.inflight.get(id) === set) this.inflight.delete(id);
    };
  }

  track(p: Promise<void>): void {
    this.background.add(p);
    void p.finally(() => this.background.delete(p));
  }

  /**
   * Resolves when background work (hook retries) has finished. Call it before shutting down; with a FakeClock,
   * advance the clock first, since retries sleep on it.
   */
  async idle(): Promise<void> {
    while (this.background.size > 0) await Promise.allSettled([...this.background]);
  }

  /** At-least-once `on_decided`: retried with doubling backoff on the clock, then `hitl.hook_failed`. */
  async retryHook(
    env: Env,
    hook: (approval: Approval) => void | Promise<void>,
    a: Approval,
    first: unknown,
  ): Promise<void> {
    const attempts = Math.max(1, Math.floor(this.options.hookRetry?.attempts ?? 5));
    let delay = parseDuration(this.options.hookRetry?.backoff ?? "1s");
    let last = first;
    for (let attempt = 2; attempt <= attempts; attempt++) {
      await sleepOn(env.clock, delay).catch(() => undefined);
      delay = Math.min(delay * 2, 300_000);
      try {
        await hook(structuredClone(a));
        return;
      } catch (e) {
        last = e;
        this.log("warn", "an on_decided hook threw; retrying", { error: errorType(e), approval_id: a.id, attempt });
      }
    }
    this.reportError(
      new HitlError("hitl.hook_failed", `An on_decided hook failed ${attempts} times for ${a.id}`, {
        cause: last,
        details: { approval_id: a.id, attempts },
      }),
    );
  }
}
