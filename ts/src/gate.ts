/**
 * The Gate (DESIGN 2.3): policy + approvers + channels + store + receipts + clock. Stateless itself: everything that
 * must survive a restart lives in the store, so any process holding an equivalent gate can answer, resume or sweep.
 *
 * Every path fails closed. Errors, timeouts, unknown results, store failures and missing approvers all deny.
 */

import {
  type Clock,
  currentSpanId,
  type DefineToolOptions,
  decodeRedactKey,
  defineTool,
  emit,
  type IdGenerator,
  isoTimestamp,
  type JsonSchemaObject,
  jcs,
  jcsDigest,
  newId,
  parseDuration,
  type StandardJsonSchema,
  systemClock,
  type Tool,
  type ToolContext,
  toolMiddleware,
  UlidIds,
  wrapTool,
} from "@viewportai/core";
import { grantFrom, scopeKeys } from "./approval/grants.js";
import { applyReview, assignReviews, cancel as cancelTransition, expireIfDue } from "./approval/lifecycle.js";
import { approvalRequest } from "./approval/request.js";
import { type Approver, type ApproverContext, type Deferred, human, isDeferred } from "./approvers/index.js";
import { Authorization } from "./authorization.js";
import type { ApprovalRequest, Channel, RespondResult } from "./channel/types.js";
import { env as envVar } from "./channel/util.js";
import { CONSOLE_URL_ENV, consoleChannel } from "./console/index.js";
import { fromBase64, randomBytes, toBase64 } from "./crypto/index.js";
import { actionDigest, freezeArgs, matchDigest } from "./digest.js";
import { HitlError, PolicyError } from "./errors.js";
import { emitApproval } from "./events.js";
import {
  DEFAULT_RESERVATION_TTL,
  DEFAULT_TIMEOUT,
  type Env,
  errorType,
  type Frozen,
  MAX_CAS_RETRIES,
  PolicyUnavailable,
  ReceiptFailure,
  StoreFailure,
  TIMED_OUT,
} from "./gate/internals.js";
import {
  type ApproverRef,
  type AuthorizeOptions,
  GATED,
  type GatedTool,
  type GatedToolOptions,
  type GateOptions,
  gatedBy,
  isPolicyDocument,
  type Logger,
  type PolicyInfo,
  type PolicyResolver,
  type RespondOptions,
  type Scorer,
  type ToolCallOptions,
} from "./gate/options.js";
import { actionFields, approvalEntry, decisionEntry, responseEntry } from "./gate/receipts.js";
import { coreParser, stableArgs } from "./gate/stable.js";
import { safeCall, type ToolArgs, validateArgs } from "./gate/tools.js";
import { type WebhookOptions, webhookHandler } from "./gate/webhooks.js";
import { HISTORY_UNAVAILABLE } from "./invariants/evaluate.js";
import {
  appendHistoryEvent,
  DEFAULT_HISTORY_MAX_ENTRIES,
  type HistoryOptions,
  historyFor,
  loadInvariantFacts,
  recordApproval,
  reserveInvariants,
  scopeId,
} from "./invariants/runtime.js";
import { initOtel, type SpanLike, startSpan, withSpan } from "./otel.js";
import { Decision, type Facts, limitAmount, limitPartition, refusal, ruleScopeMatches } from "./policy/evaluate.js";
import { lintPolicy } from "./policy/lint.js";
import { type Masked, maskedPaths } from "./policy/masked.js";
import type { ApproverSpec, Rule } from "./policy/normalize.js";
import { Policy, type PolicyInput } from "./policy/policy.js";
import { operatorActionEntry, type ReceiptEntry, ReceiptLog } from "./receipts/chain.js";
import { FileReceipts } from "./receipts/file.js";
import { deriveRedactKey, redactionMarker, redactSecrets } from "./redact.js";
import { maskDeclared } from "./redact-declared.js";
import { terminalChannel } from "./runtime.js";
import { currentFake, FAKE_SCOPE, type FakeScope } from "./scope.js";
import { MemoryStore } from "./store/memory.js";
import {
  type ApprovalQuery,
  type Execution,
  type HeldReservation,
  type HitlStore,
  isConflict,
  type ReceiptStore,
} from "./store/types.js";
import {
  type Action,
  type Approval,
  type AuthorizationStatus,
  type Grant,
  isTerminal,
  type Requirement,
  type Review,
  type ReviewInput,
  requirementRules,
} from "./types.js";
import { isPlainObject, sleepOn } from "./util.js";

// ---------------------------------------------------------------- Gate

/**
 * Puts a policy and, when needed, a human between an agent and its side effects.
 *
 * ```ts
 * const gate = new Gate("policies/refunds.yaml");
 * const issueRefund = gate.tool({ name: "issue_refund", input_schema, execute });
 * ```
 */
export type {
  ApproverRef,
  AuthorizeOptions,
  GatedTool,
  GatedToolOptions,
  GateMode,
  GateOptions,
  IdentityResolver,
  Logger,
  PolicyInfo,
  PolicyResolver,
  RespondOptions,
  Reviewer,
  Scorer,
  ToolCallOptions,
} from "./gate/options.js";
export { gatedBy } from "./gate/options.js";
export type { WebhookOptions } from "./gate/webhooks.js";

class IdentityUnavailable extends Error {}

/** Placeholder for calls that never evaluate (a resolver gate before resolution): denies everything. */
/**
 * A redaction master key, decoded and checked by core (`decodeRedactKey`: `hex:` / canonical `base64:` / UTF-8, at
 * least 32 bytes with 16 distinct byte values). Bytes are checked by the same rules. Invalid keys are
 * `hitl.config_invalid`, carrying core's reason and error as the cause.
 */
function decodeMasterKey(k: string | Uint8Array): Uint8Array {
  try {
    return decodeRedactKey(typeof k === "string" ? k : `base64:${toBase64(k)}`);
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    throw new HitlError(
      "hitl.config_invalid",
      `The redaction key is invalid (${why}): use a generated key (openssl rand -hex 32, then VIEWPORT_REDACT_KEY=hex:<that>)`,
      { cause: e },
    );
  }
}

const NO_POLICY = Policy.fromObject({ default: "deny" });
/** A throwaway redaction key: H6-4 only compares which values the redaction changes. */
const MASK_PROBE_KEY = "viewport-hitl-redaction-probe-00000000000";

export class Gate {
  /** The single policy; null when `policyResolver` resolves one per tenant. */
  private policyValue: Policy | null;
  /** Resolved policies by content key (Policy digest, document JCS digest, path), never by tenant. */
  private readonly policyCache = new Map<string, Policy>();
  /** The last policy resolved per tenant, for the synchronous `request()` only. */
  private readonly lastResolved = new Map<string | null, Policy>();
  private readonly policyInput: PolicyInput | undefined;
  private readonly options: GateOptions;
  private readonly store: HitlStore;
  private readonly baseClock: Clock;
  private readonly ids: IdGenerator;
  private readonly channelMap: Map<string, Channel>;
  private readonly approverMap: Map<string, Approver>;
  private readonly scorerMap = new Map<string, Scorer>();
  private readonly receiptLog: ReceiptLog | null;
  private readonly decidedHooks = new Set<(approval: Approval) => void | Promise<void>>();
  private readonly defaultTimeoutMs: number;
  private readonly reservationTtlMs: number;
  private readonly executionLeaseMs: number;
  private readonly warned = new Set<string>();
  /** Gated actions (by call id) whose outcome was already reported, bounded. */
  private readonly observed = new Set<string>();

  /** Remembered approvals: `gate.grants.revoke(id)`. */
  readonly grants: { revoke(id: string): Promise<boolean>; list(action: Action): Promise<Grant[]> };

  constructor();
  constructor(policy: string | readonly string[] | Policy, options?: Omit<GateOptions, "policy">);
  constructor(options: GateOptions);
  constructor(policy: Record<string, unknown>, options?: Omit<GateOptions, "policy">);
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
    this.redactMode = this.decideRedactMode();
    this.receiptLog = this.makeReceipts(options.receipts);
    if (options.policyResolver && options.policy !== undefined)
      throw new HitlError("hitl.gate_options", "pass policy or policyResolver, not both");
    this.policyValue = options.policyResolver ? null : this.loadPolicy();
    this.grants = {
      revoke: (id) => this.store.revokeGrant(id, isoTimestamp(this.baseClock.now())),
      list: (action) =>
        this.store.findGrants({
          tenant: action.tenant ?? this.options.tenant ?? null,
          scopeKeys: scopeKeys(action),
          tool: action.tool,
          nowIso: isoTimestamp(this.baseClock.now()),
        }),
    };
    void initOtel();
  }

  private makeReceipts(r: GateOptions["receipts"]): ReceiptLog | null {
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

  private loadPolicy(): Policy {
    return this.buildPolicy(this.policyInput);
  }

  /** Load and validate any policy input with the gate's options (approvers, scorers, reviewer). */
  private buildPolicy(input: PolicyInput | undefined): Policy {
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

  /** N6: a quorum over a shared-secret webhook channel can never be met by distinct people: a load error. */
  private checkSharedSecrets(policy: Policy): void {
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

  /** Scopes whose invariant history was lost in this process (R4). */
  private readonly taintedScopes = new Set<string>();

  /**
   * Clear a history taint (R4): an operator confirms the scope's history may be trusted again. Recorded as an
   * `operator_action` receipt (`history.clear_taint`) on the scope's tenant chain.
   */
  async clearHistoryTaint(scope: string, options: { by: string }): Promise<void> {
    const env = this.env();
    this.taintedScopes.delete(scope);
    await env.store.clearTaint?.(scope);
    const tenant = scope.slice(0, scope.indexOf("|"));
    await env.receipts?.append(
      operatorActionEntry({
        action: "history.clear_taint",
        target: scope,
        by: options.by,
        ...(tenant && tenant !== "-" ? { tenant } : {}),
      }),
    );
  }

  /**
   * Operator remedy for write-ahead history that stays pending (an execution whose settle never finalized it, or an
   * orphan whose execution record was never written): finalize its entries as `ok: false, abandoned: true` and write
   * an `operator_action` receipt (`history.clear_pending`). Until then pending entries stay conservative. Scopes come
   * from the execution record, or `scopes` for an orphan. Returns how many entries changed.
   */
  async clearPendingHistory(
    executionKey: string,
    options: { by: string; tenant?: string | null; scopes?: readonly string[] },
  ): Promise<number> {
    const env = this.env();
    const exec = await env.store.getExecution(executionKey);
    if (exec && (exec.action.tenant ?? null) !== (options.tenant ?? null))
      throw new HitlError("hitl.unknown_execution", `No execution ${executionKey}`);
    const scopes = options.scopes ?? exec?.history?.scopes;
    if (!scopes) throw new HitlError("hitl.unknown_execution", `No execution ${executionKey}; pass its scopes`);
    // Round 6 low: explicit scopes carry the tenant prefix (`<tenant>|<kind>:<id>`); they must be the caller's tenant.
    const prefix = `${exec ? (exec.action.tenant ?? "-") : (options.tenant ?? "-")}|`;
    const foreign = scopes.filter(
      (sc) => !sc.startsWith(prefix) || !/^(thread|session|actor|tenant):/.test(sc.slice(prefix.length)),
    );
    if (foreign.length > 0)
      throw new HitlError(
        "hitl.tenant_mismatch",
        `Scopes outside tenant ${prefix.slice(0, -1)}: ${foreign.join(", ")}`,
      );
    if (!env.store.updateHistory)
      throw new HitlError("hitl.store_unsupported", `store "${env.store.name}" cannot update history`);
    let changed = 0;
    for (const scope of scopes) {
      const id = `wal:${executionKey}:${scope}`;
      const entry = (await env.store.readHistory(scope)).find((e) => e.id === id);
      if (entry?.event.pending !== true) continue;
      const { pending: _p, ...event } = entry.event;
      if (await env.store.updateHistory(id, { ...event, ok: false, abandoned: true })) changed++;
    }
    // The receipt goes to the execution's tenant chain.
    const tenant = exec ? (exec.action.tenant ?? undefined) : (options.tenant ?? undefined);
    await env.receipts?.append(
      operatorActionEntry({
        action: "history.clear_pending",
        target: executionKey,
        by: options.by,
        ...(tenant ? { tenant } : {}),
      }),
    );
    return changed;
  }

  private readonly redactKeys = new Map<string, { key: Uint8Array; until: number }>();
  private processKey: Uint8Array | undefined;
  private readonly redactMode: "custom" | "master" | "store" | "process";

  /**
   * How the default redactor gets its key (R1, F2). An explicit master key (`redactKey` / VIEWPORT_REDACT_KEY)
   * derives a key per tenant with no storage; `redactKey: "store"` opts into a key persisted per tenant in the store
   * (development only: store readers could brute-force masked values); a memory store without a key uses a random key
   * per gate. A shared store with no key and no opt-in is a configuration error: no silent fallback in production.
   */
  private decideRedactMode(): "custom" | "master" | "store" | "process" {
    // Resolved eagerly (round 7 low): a conflicting alias or an invalid key fails construction, not the first request.
    const rk = this.explicitRedactKey();
    if (this.options.redact !== undefined) {
      if (this.options.redact !== false && rk !== undefined && rk !== "store") this.masterKey = decodeMasterKey(rk);
      return "custom";
    }
    if (this.options.redactKey === undefined && rk === "store")
      throw new HitlError(
        "hitl.config_invalid",
        'VIEWPORT_REDACT_KEY=store is refused: store mode must be chosen in code (redactKey: "store")',
      );
    if (rk === "store") {
      this.log(
        "warn",
        "redactKey store: set VIEWPORT_REDACT_KEY in production; store readers can brute-force masked values",
      );
      return "store";
    }
    if (rk !== undefined) {
      this.masterKey = decodeMasterKey(rk);
      return "master";
    }
    if (this.store.getSecret && this.store.name !== "memory")
      throw new HitlError(
        "hitl.config_invalid",
        `The default redactor needs a key with a shared store ("${this.store.name}"): set VIEWPORT_REDACT_KEY (from a secret manager) or redactKey, or pass redactKey: "store" for development`,
      );
    return "process";
  }

  /** The tenant tag in derived and stored key names: `t:<tenant>`, or `none` without a tenant. */
  private static tenantTag(tenant: string | null | undefined): string {
    return tenant === null || tenant === undefined ? "none" : `t:${tenant}`;
  }

  /** The redaction key for one tenant. Never logged, persisted (except in store mode), sent or recorded. */
  private async redactKeyFor(env: Env, tenant: string | undefined): Promise<Uint8Array | string> {
    const tag = Gate.tenantTag(tenant);
    const now = Date.now();
    const cached = this.redactKeys.get(tag);
    if (cached && cached.until > now) return cached.key;
    if (
      this.redactMode === "master" ||
      (this.redactMode === "custom" && this.explicitRedactKey() !== undefined && this.explicitRedactKey() !== "store")
    ) {
      this.masterKey ??= decodeMasterKey(this.explicitRedactKey() as string | Uint8Array);
      const key = deriveRedactKey(this.masterKey, tenant);
      this.redactKeys.set(tag, { key, until: Number.POSITIVE_INFINITY });
      return key;
    }
    const store = env.store;
    if (this.redactMode === "store" && store.getSecret && store.putSecretIfAbsent) {
      const name = `redact:${tag}`;
      const got = (await store.getSecret(name)) ?? (await store.putSecretIfAbsent(name, toBase64(randomBytes(32))));
      const key = fromBase64(got);
      // Re-read after a minute so a rotation in another process reaches this one.
      this.redactKeys.set(tag, { key, until: now + 60_000 });
      return key;
    }
    this.processKey ??= randomBytes(32);
    return this.processKey;
  }

  private masterKey: Uint8Array | undefined;

  /**
   * The master key: option `redactKey` > `VIEWPORT_REDACT_KEY` > `VIEWPORT_HITL_REDACT_KEY` (deprecated alias, warned
   * once). Both variables set to different values is `hitl.config_invalid`.
   */
  private explicitRedactKey(): Uint8Array | string | undefined {
    if (this.options.redactKey !== undefined) return this.options.redactKey;
    const shared = envVar("VIEWPORT_REDACT_KEY");
    const legacy = envVar("VIEWPORT_HITL_REDACT_KEY");
    if (shared && legacy && shared !== legacy)
      throw new HitlError(
        "hitl.config_invalid",
        "VIEWPORT_REDACT_KEY and VIEWPORT_HITL_REDACT_KEY are both set and differ: keep VIEWPORT_REDACT_KEY only",
      );
    if (shared) return shared;
    if (legacy && !this.warnedLegacyKey) {
      this.warnedLegacyKey = true;
      this.log("warn", "VIEWPORT_HITL_REDACT_KEY is deprecated: rename it to VIEWPORT_REDACT_KEY (shared with core)");
    }
    return legacy || undefined;
  }

  private warnedLegacyKey = false;

  /**
   * Replace the stored redaction key for a tenant (`redactKey: "store"` only; explicit rotation). Markers written
   * before keep their old form; other processes pick the new key up within a minute.
   */
  async rotateRedactKey(tenant: string | null = null): Promise<void> {
    if (this.redactMode !== "store")
      throw new HitlError("hitl.redact_key", 'Only a stored redaction key (redactKey: "store") can be rotated here');
    const store = this.env().store;
    if (!store.putSecret) throw new HitlError("hitl.redact_key", `store "${store.name}" keeps no secrets`);
    const tag = Gate.tenantTag(tenant);
    const key = randomBytes(32);
    await store.putSecret(`redact:${tag}`, toBase64(key));
    this.redactKeys.set(tag, { key, until: Date.now() + 60_000 });
  }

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
  private async resolvePolicy(tenant: string | null, clock: Clock): Promise<Policy> {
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
  private async envFor(tenant: string | null): Promise<Env> {
    const base = this.env();
    if (this.policyValue) return base;
    return { ...base, policy: await this.resolvePolicy(tenant, base.clock), tenant };
  }

  private policyUnavailable(e: PolicyUnavailable): HitlError {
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

  /** Register a named risk scorer referenced from YAML `risk: [...]`. */
  scorer(name: string, fn: Scorer): this {
    this.scorerMap.set(name, fn);
    return this;
  }

  /** Run `fn` after every terminal transition, wherever `respond` ran. Returns an unsubscribe function. */
  onDecided(fn: (approval: Approval) => void | Promise<void>): () => void {
    this.decidedHooks.add(fn);
    return () => this.decidedHooks.delete(fn);
  }

  /** Reload policies. A failed reload throws `PolicyError` and keeps the old policy. */
  reload(): PolicyInfo {
    this.policyCache.clear();
    this.lastResolved.clear();
    if (!this.policyValue) return { digest: "", files: [], rules: 0 };
    const next = this.loadPolicy();
    this.policyValue = next;
    return { digest: next.digest, files: next.files, rules: next.rules.length };
  }

  // ---------------------------------------------------------------- environment

  private env(): Env {
    const fake = (this.options as { [FAKE_SCOPE]?: FakeScope })[FAKE_SCOPE] ?? currentFake();
    const policy = this.policyValue ?? NO_POLICY;
    if (fake) return { store: fake.store, clock: fake.clock, receipts: null, fake, policy };
    return { store: this.store, clock: this.baseClock, receipts: this.receiptLog, fake: undefined, policy };
  }

  private log(level: keyof Logger, message: string, fields?: Record<string, unknown>): void {
    try {
      this.options.logger?.[level]?.(message, fields);
    } catch {
      // A broken logger must never change an outcome.
    }
  }

  private reportError(error: HitlError): void {
    this.log("error", error.message, { code: error.code });
    try {
      this.options.onError?.(error);
    } catch {
      // ignored: hooks cannot change outcomes
    }
  }

  private async io<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      throw new StoreFailure(e);
    }
  }

  private async receipt(env: Env, entry: ReceiptEntry, required: boolean): Promise<void> {
    if (!env.receipts) return;
    try {
      await env.receipts.append(entry);
    } catch (e) {
      const err = new HitlError("hitl.receipt_failed", `Could not write a ${entry.kind} receipt`, { cause: e });
      this.reportError(err);
      if (required && (this.options.receiptsRequired ?? true)) throw new ReceiptFailure(e);
    }
  }

  // ---------------------------------------------------------------- actions

  private normalizeAction(input: Action): Action {
    if (!isPlainObject(input) || typeof input.tool !== "string" || input.tool.length === 0) {
      throw new HitlError("hitl.action_invalid", "an action needs a non-empty `tool` name");
    }
    const context = { ...(this.options.context ?? {}), ...(input.context ?? {}) };
    const tenant = input.tenant ?? this.options.tenant;
    return {
      tool: input.tool,
      // `args: null` means no args, like undefined: `{}` in both languages.
      args: input.args === undefined || input.args === null ? {} : input.args,
      ...(input.call_id !== undefined ? { call_id: input.call_id } : {}),
      ...(input.actor !== undefined ? { actor: input.actor } : {}),
      ...(input.resource !== undefined ? { resource: input.resource } : {}),
      ...(tenant !== undefined ? { tenant } : {}),
      ...(Object.keys(context).length > 0 ? { context } : {}),
      ...(input.risk !== undefined ? { risk: input.risk } : {}),
    };
  }

  private async score(env: Env, action: Action): Promise<number> {
    const clock = env.clock;
    let total = typeof action.risk === "number" && Number.isFinite(action.risk) ? action.risk : 0;
    const timeoutMs = this.options.scorerTimeoutMs ?? 1000;
    for (const name of env.policy.risk) {
      const fn = this.scorerMap.get(name);
      if (!fn) {
        if (!this.warned.has(name)) {
          this.warned.add(name);
          this.log("error", `risk scorer "${name}" is not registered; it scores 100`, { scorer: name });
        }
        total += 100;
        continue;
      }
      const stop = new AbortController();
      try {
        const timedOut = sleepOn(clock, timeoutMs, stop.signal).then(
          () => TIMED_OUT,
          () => TIMED_OUT,
        );
        const v = await Promise.race([Promise.resolve().then(() => fn(action)), timedOut]);
        if (v === TIMED_OUT) throw new Error("scorer timed out");
        total += typeof v === "number" && Number.isFinite(v) ? v : 100;
      } catch (e) {
        this.log("warn", `risk scorer "${name}" failed; it scores 100`, { scorer: name, error: errorType(e) });
        total += 100;
      } finally {
        stop.abort();
      }
    }
    return Math.max(0, Math.min(100, Math.round(total)));
  }

  private freeze(env: Env, action: Action, discriminator: string | null): Frozen {
    const f = freezeArgs(action.args);
    const boundPaths = env.policy.boundPaths;
    const frozenAction = { ...action, args: f.args };
    return {
      action: frozenAction,
      args: f.args,
      argsDigest: f.digest,
      digest: actionDigest(frozenAction, f.digest, boundPaths, discriminator ?? undefined),
      nonce: discriminator,
      boundPaths,
    };
  }

  /** Recompute an action digest the way an approval bound it. */
  private digestFor(action: Action, approval: Pick<Approval, "bound_paths" | "nonce">): string {
    const f = freezeArgs(action.args);
    return actionDigest({ ...action, args: f.args }, f.digest, approval.bound_paths, approval.nonce ?? undefined);
  }

  private limitKey(rule: Rule, action: Action): string {
    return `${action.tenant ?? "-"}|${rule.id}|${limitPartition(rule, action)}`;
  }

  private async facts(
    env: Env,
    action: Action,
    frozen: Frozen,
    self?: "approved",
    toolCallId?: string,
  ): Promise<Facts> {
    const now = env.clock.now();
    const invariants = env.policy.invariants;
    const invariantFacts =
      invariants.length === 0
        ? undefined
        : {
            ...(await this.io(async () => {
              const loaded = await loadInvariantFacts(env.store, invariants, action, now);
              const local = [...new Set(invariants.map((i) => i.scope))].filter((k) => {
                const id = scopeId(k, action);
                return id !== null && this.taintedScopes.has(id);
              });
              const tainted = [...new Set([...(loaded.tainted ?? []), ...local])];
              return tainted.length > 0 ? { ...loaded, tainted } : loaded;
            })),
            ownOutcomes: this.options.invariants?.ownApprovals ?? true,
            ...(self ? { self } : {}),
            ...(toolCallId !== undefined ? { toolCallId } : {}),
          };
    const usage: Record<string, number> = {};
    for (const rule of env.policy.rules) {
      if (!rule.limit || !ruleScopeMatches(rule, action)) continue;
      const limit = rule.limit;
      usage[rule.id] = await this.io(() => env.store.usage(this.limitKey(rule, action), limit.perMs, now));
    }
    const keys = scopeKeys(action);
    const grants =
      keys.length === 0
        ? []
        : await this.io(() =>
            env.store.findGrants({
              tenant: action.tenant ?? null,
              scopeKeys: keys,
              tool: action.tool,
              nowIso: isoTimestamp(now),
            }),
          );
    return {
      usage,
      grants,
      actionDigest: matchDigest(action, frozen.argsDigest, frozen.boundPaths),
      ...(invariantFacts ? { invariants: invariantFacts } : {}),
    };
  }

  private evaluateWith(env: Env, action: Action, facts: Facts, schemas: AuthorizeOptions = {}): Decision {
    return env.policy.evaluate(action, facts, {
      defaultTimeoutMs: this.defaultTimeoutMs,
      masked: this.maskedFor(env, action, schemas) ?? null,
    });
  }

  /** The schemas declared secrets come from: inputSchema and the adapter's secretsSchema (deduped). */
  private schemasOf(options: Pick<AuthorizeOptions, "inputSchema" | "secretsSchema">): Record<string, unknown>[] {
    const { inputSchema, secretsSchema } = options;
    if (secretsSchema === undefined || secretsSchema === inputSchema)
      return inputSchema === undefined ? [] : [inputSchema];
    return inputSchema === undefined ? [secretsSchema] : [inputSchema, secretsSchema];
  }

  /**
   * H6-4: which paths of this action the redaction masks (declared secrets, policy `secrets:`, the default rules or a
   * custom redactor), found by redacting with a throwaway key and comparing. Reasons never print those values.
   */
  private maskedFor(env: Env, action: Action, options: AuthorizeOptions): Masked | undefined {
    if (this.options.redact === false) return undefined;
    const { args } = this.redactArgs(
      action,
      "",
      MASK_PROBE_KEY,
      this.schemasOf(options),
      env.policy.secretPaths(action.tool),
    );
    return maskedPaths(action.args, args);
  }

  /** Policy only: loads facts (limit usage, grants), then runs the pure engine. Store failures deny. */
  async evaluate(input: Action): Promise<Decision> {
    const action = this.normalizeAction(input);
    let env: Env;
    try {
      env = await this.envFor(action.tenant ?? null);
    } catch (e) {
      if (!(e instanceof PolicyUnavailable)) throw e;
      return refusal("", this.policyUnavailable(e).message, 0);
    }
    action.risk = await this.score(env, action);
    let frozen: Frozen;
    try {
      frozen = this.freeze(env, action, null);
    } catch (e) {
      return refusal(env.policy.digest, `Invalid args: ${(e as Error).message}`, action.risk);
    }
    try {
      return this.evaluateWith(env, frozen.action, await this.facts(env, frozen.action, frozen));
    } catch (e) {
      if (e instanceof StoreFailure)
        return refusal(env.policy.digest, "The approval store is unavailable", action.risk);
      throw e;
    }
  }

  // ---------------------------------------------------------------- authorize

  /**
   * The full lifecycle: evaluate, create or find the approval, ask approvers, wait or suspend, consume. Never throws
   * for denied, expired or pending outcomes. Throws `HitlError("hitl.key_required")` in suspend mode without a
   * `call_id` or `key`.
   */
  async authorize(input: Action, options: AuthorizeOptions = {}): Promise<Authorization> {
    const action0 = this.normalizeAction(input);
    let env: Env;
    try {
      env = await this.envFor(action0.tenant ?? null);
    } catch (e) {
      if (!(e instanceof PolicyUnavailable)) throw e;
      const err = this.policyUnavailable(e);
      const d = refusal("", err.message, 0);
      const base = this.env();
      await this.receipt(base, decisionEntry(action0, null, d, "authorize", err.code), false);
      const auth = this.refuse(action0, d, err.code, err.message);
      this.observe(base, auth, options, base.clock.now());
      return auth;
    }
    const wait = options.wait ?? (this.options.mode ?? "wait") === "wait";
    const started = env.clock.now();
    const span = startSpan("viewport.hitl.gate", {
      "gen_ai.tool.name": action0.tool,
      ...(action0.call_id !== undefined ? { "gen_ai.tool.call.id": action0.call_id } : {}),
      "viewport.hitl.policy_digest": env.policy.digest,
    });
    let auth: Authorization;
    try {
      auth = await withSpan(span, () =>
        this.authorizeInner(env, action0, { ...options, wait, span } as AuthorizeOptions & { wait: boolean }, started),
      );
    } catch (e) {
      span.recordError(errorType(e));
      span.end();
      throw e;
    }
    span.setAttribute("viewport.hitl.effect", auth.decision.effect);
    span.setAttribute("viewport.hitl.status", auth.status);
    span.setAttribute("viewport.hitl.rules", auth.decision.rules);
    span.setAttribute("viewport.hitl.risk", auth.decision.risk);
    if (auth.approval) span.setAttribute("viewport.hitl.approval_id", auth.approval.id);
    if (auth.status === "pending")
      span.addEvent("viewport.hitl.approval.requested", { "viewport.hitl.approval_id": auth.approval?.id ?? "" });
    if (auth.code) span.recordError(auth.code);
    span.end();
    if (auth.status !== "pending") {
      const status = auth.status;
      await this.remember(
        env,
        env.policy.invariants.length > 0,
        (opts) =>
          recordApproval(
            env.store,
            env.policy.invariants,
            auth.action,
            status,
            env.clock.now(),
            this.ids,
            opts,
            options.toolCallId,
          ),
        {
          tool: auth.action.tool,
          ...(auth.action.call_id !== undefined ? { call_id: auth.action.call_id } : {}),
          scopes: historyFor(env.policy.invariants, auth.action)?.scopes ?? [],
        },
      );
    }
    this.observe(env, auth, options, started);
    return auth;
  }

  /**
   * The execution-time check for adapters with a native approval step: like `authorize` with `consume: true`, but it
   * only redeems an approval that already exists for this exact action and never creates one. Args tampered with
   * after approval are refused (`hitl.not_approved`) without a new pending approval or a channel notification.
   * Allowed actions still pass (and reserve limits); denied ones are refused.
   */
  redeem(input: Action, options: Omit<AuthorizeOptions, "create" | "consume"> = {}): Promise<Authorization> {
    return this.authorize(input, { wait: false, ...options, create: false, consume: true });
  }

  /** One event per gated action at its outcome; the execution point owns it when a hook only checked. */
  private emit(auth: Authorization, options: AuthorizeOptions): void {
    const approval = auth.approval;
    const waitMs = approval?.decided_at
      ? Math.max(0, Date.parse(approval.decided_at) - Date.parse(approval.requested_at))
      : undefined;
    try {
      emitApproval({
        tool: auth.action.tool,
        ...(auth.action.call_id !== undefined ? { callId: auth.action.call_id } : {}),
        ...(auth.action.tenant !== undefined ? { tenant: auth.action.tenant } : {}),
        ...(options.toolCallId !== undefined ? { toolCallId: options.toolCallId } : {}),
        status: auth.status,
        decision: auth.decision,
        approval,
        ...(approval && waitMs !== undefined ? { waitMs } : {}),
        ...((options.sink ?? this.options.sink) ? { sink: options.sink ?? this.options.sink } : {}),
      });
    } catch (e) {
      this.log("warn", "an event sink threw", { error: errorType(e) });
    }
  }

  private observe(env: Env, auth: Authorization, options: AuthorizeOptions, started: number): void {
    if (auth.status === "pending") {
      // D2: one pending event per approval at suspension; the terminal event carries the same approval_id.
      const id = auth.approval?.id;
      if (id === undefined || this.observed.has(`pending\u0000${id}`)) return;
      this.observed.add(`pending\u0000${id}`);
      this.emit(auth, options);
      return;
    }
    if (options.consume === false && auth.granted) return;
    // A hook and an execution wrapper can both reach the same outcome for one call: report it once. Keyed by status
    // too, so a later grant is never hidden behind an earlier refusal.
    if (auth.action.call_id !== undefined) {
      const key = `${options.adapter ?? "gate"}\u0000${options.scope ?? "-"}\u0000${auth.action.tool}\u0000${auth.action.call_id}\u0000${auth.status}`;
      if (this.observed.has(key)) return;
      this.observed.add(key);
      if (this.observed.size > 4096) this.observed.delete(this.observed.values().next().value as string);
    }
    this.emit(auth, options);
    const approval = auth.approval;
    env.fake?.record({
      tool: auth.action.tool,
      args: auth.action.args,
      effect: auth.decision.effect,
      status: auth.status,
      rules: auth.decision.rules,
      reason: auth.decision.reason,
      risk: auth.decision.risk,
      approval,
      asked: approval !== null,
    });
    void started;
  }

  private refuse(
    action: Action,
    decision: Decision,
    code: string | undefined,
    message: string,
    approval: Approval | null = null,
    status: AuthorizationStatus = "denied",
  ): Authorization {
    const base = new Authorization({ status, action, args: action.args, decision, approval, message, code });
    const custom = this.options.denyMessage;
    if (!custom) return base;
    let text = message;
    try {
      text = custom(base);
    } catch (e) {
      this.log("warn", "denyMessage threw; using the default message", { error: errorType(e) });
    }
    return new Authorization({ status, action, args: action.args, decision, approval, message: text, code });
  }

  private refusalMessage(approval: Approval | null, decision: Decision, status: AuthorizationStatus): string {
    if (approval?.message) return approval.message;
    if (decision.reason)
      return status === "denied" || status === "allowed"
        ? decision.reason
        : `Not approved: ${status}. ${decision.reason}`;
    return `Not approved: ${status}`;
  }

  private async authorizeInner(
    env: Env,
    action0: Action,
    options: AuthorizeOptions & { wait: boolean },
    started: number,
  ): Promise<Authorization> {
    const digest0 = env.policy.digest;
    // 1. Args fail the tool's input schema: deny before any rule runs.
    if (options.inputSchema) {
      const problem = validateArgs(options.inputSchema, action0.args, this.maskedFor(env, action0, options));
      if (problem) {
        const d = refusal(digest0, `Invalid args: ${problem}`);
        await this.receipt(env, decisionEntry(action0, null, d, "authorize", "hitl.invalid_args"), false);
        return this.refuse(action0, d, "hitl.invalid_args", d.reason);
      }
    }
    action0.risk = await this.score(env, action0);
    const discriminator =
      action0.call_id !== undefined
        ? null
        : options.key !== undefined
          ? `key:${options.key}`
          : options.executionKey !== undefined
            ? `exec:${options.executionKey}`
            : this.ids.next("nonce");
    let frozen: Frozen;
    try {
      frozen = this.freeze(env, action0, discriminator);
    } catch (e) {
      const d = refusal(digest0, `Invalid args: ${(e as Error).message}`, action0.risk);
      return this.refuse(action0, d, "hitl.invalid_args", d.reason);
    }
    const action = frozen.action;
    try {
      // D1: a consume under a known execution key is a re-entry (another process, or a retried step).
      const execKey =
        options.consume === false
          ? undefined
          : (options.executionKey ??
            (options.adapter !== undefined && action.call_id !== undefined
              ? `${options.adapter}:${options.scope ?? "-"}:${action.call_id}:${frozen.digest}`
              : undefined));
      if (execKey !== undefined) {
        // Only a key the host passed is re-entrant (a durable identity such as `<workflow_id>:<step_id>`); keys the
        // gate derives from client-visible ids are leased (C1).
        if ((options as { _explicitKey?: boolean })._explicitKey === undefined)
          (options as { _explicitKey?: boolean })._explicitKey = options.executionKey !== undefined;
        (options as { executionKey?: string }).executionKey = execKey;
        const existing = await this.io(() => env.store.getExecution(execKey));
        if (existing) return await this.reenter(env, existing, action, frozen);
      }
      // 2. Evaluate with fresh facts.
      const key = `${options.key ?? `${options.adapter ?? "gate"}:${options.scope ?? "-"}:${action.call_id ?? discriminator}`}:${frozen.digest}`;
      const facts = await this.facts(env, action, frozen, undefined, options.toolCallId);
      let decision = this.evaluateWith(env, action, facts, options);
      // A call with an approval of its own resolves (and consumes) that approval, with its granted args: a grant
      // remembered by the same review never turns it into a plain allow of the original args.
      let own: Approval | null = null;
      if (decision.effect === "allow" && decision.rules.some((r) => r.startsWith("grant:"))) {
        own =
          (await this.findCurrent(env, key)) ??
          (discriminator?.startsWith("nonce") === true
            ? null
            : await this.findEdited(env, key.slice(0, key.length - frozen.digest.length), action));
        if (own) decision = this.evaluateWith(env, action, { ...facts, grants: [] }, options);
      }
      await this.receipt(env, decisionEntry(action, frozen, decision, "authorize"), true);
      if (decision.effect === "deny")
        return this.refuse(
          action,
          decision,
          decision.reason.includes(HISTORY_UNAVAILABLE) ? HISTORY_UNAVAILABLE : undefined,
          this.refusalMessage(null, decision, "denied"),
        );
      if (decision.effect === "allow") {
        if (options.consume === false)
          return new Authorization({
            status: "allowed",
            action,
            args: frozen.args,
            decision,
            approval: null,
            message: "",
          });
        const reserved = await this.reserve(env, action, decision);
        if (reserved === "exceeded") return this.retryOverLimit(env, action0, options, started);
        const put = await this.putExecution(
          env,
          options.executionKey,
          action,
          frozen.digest,
          decision,
          null,
          reserved,
          options.toolCallId,
          (options as { _explicitKey?: boolean })._explicitKey === true,
        );
        if (!put.created) {
          await this.releaseAll(env, reserved.ids);
          return this.reenter(env, put.execution, action, frozen);
        }
        return this.granted(env, put.execution, action, frozen.args, decision, null);
      }
      // 3. Ask: find or create the approval for this exact action.
      if (!options.wait && action.call_id === undefined && options.key === undefined) {
        throw new HitlError(
          "hitl.key_required",
          "Suspend mode needs a call_id on the action or a caller key; the gate refuses to guess",
        );
      }
      let approval = own ?? (await this.findCurrent(env, key));
      const tp = approval?.trace?.traceparent;
      if (typeof tp === "string") (options as { span?: SpanLike }).span?.link(tp);
      if (!approval && options.create === false && discriminator?.startsWith("nonce") !== true)
        approval = await this.findEdited(env, key.slice(0, key.length - frozen.digest.length), action);
      if (!approval && options.create === false) {
        return this.refuse(
          action,
          decision,
          "hitl.not_approved",
          "Not approved: no approval exists for this exact action (were the args changed after approval?)",
        );
      }
      if (!approval) {
        const redactKey = await this.redactKeyFor(env, action.tenant);
        const created = await this.io(() =>
          env.store.createOrGet(this.newApproval(env, action, frozen, decision, key, options, redactKey)),
        );
        approval = created.approval;
        if (created.created) {
          await this.receipt(env, approvalEntry("approval_requested", approval), true);
          approval = await this.solicit(env, approval, options.wait, options.signal);
        }
      }
      return await this.settleApproval(env, approval, action, frozen, options, started, 0);
    } catch (e) {
      if (e instanceof StoreFailure) {
        this.reportError(
          new HitlError("hitl.store_unavailable", "The approval store is unavailable", { cause: e.cause }),
        );
        const d = refusal(digest0, "The approval store is unavailable", action.risk ?? 0);
        return this.refuse(action, d, "hitl.store_unavailable", d.reason);
      }
      if (e instanceof ReceiptFailure) {
        const d = refusal(digest0, "The audit receipt could not be written", action.risk ?? 0);
        return this.refuse(action, d, "hitl.receipt_failed", d.reason);
      }
      throw e;
    }
  }

  private async retryOverLimit(
    env: Env,
    action0: Action,
    options: AuthorizeOptions & { wait: boolean },
    started: number,
  ): Promise<Authorization> {
    const tries = ((options as { _limitTries?: number })._limitTries ?? 0) + 1;
    if (tries > 3) {
      const d = refusal(env.policy.digest, "Limit usage changed while authorizing; try again", action0.risk ?? 0);
      return this.refuse(action0, d, "hitl.limit_contention", d.reason);
    }
    return this.authorizeInner(
      env,
      { ...action0 },
      { ...options, _limitTries: tries } as AuthorizeOptions & { wait: boolean },
      started,
    );
  }

  /** Follow `superseded_by` from the approval stored under `key`. */
  private async findCurrent(env: Env, key: string): Promise<Approval | null> {
    let a = await this.io(() => env.store.findByKey(key));
    for (let i = 0; a?.superseded_by && i < 32; i++) {
      const next: string = a.superseded_by;
      a = await this.io(() => env.store.get(next));
    }
    return a ? this.load(env, a.id) : null;
  }

  /**
   * Redeem with an approver's edited args: the approval of the same call (`<key prefix>`) whose `granted_digest` is
   * the digest of these args. Nothing matching: null (the caller refuses; nothing is created).
   */
  private async findEdited(env: Env, prefix: string, action: Action): Promise<Approval | null> {
    const find = env.store.findByKeyPrefix;
    if (!find) return null;
    const candidates = await this.io(() => find.call(env.store, prefix, 16));
    for (const c of candidates) {
      const current = await this.findCurrent(env, c.idempotency_key);
      if (!current?.granted_digest) continue;
      let presented: string;
      try {
        presented = this.digestFor(action, current);
      } catch {
        continue;
      }
      if (presented === current.granted_digest) return current;
    }
    return null;
  }

  private newApproval(
    env: Env,
    action: Action,
    frozen: Frozen,
    decision: Decision,
    key: string,
    options: AuthorizeOptions,
    redactKey: Uint8Array | string,
  ): Approval {
    const now = env.clock.now();
    const redacted = this.redactArgs(
      action,
      frozen.argsDigest,
      redactKey,
      this.schemasOf(options),
      env.policy.secretPaths(action.tool),
    );
    return {
      id: this.ids.next("apr"),
      idempotency_key: key,
      status: "pending",
      version: 1,
      tenant: action.tenant ?? null,
      action: { ...action, args: redacted.args },
      args_digest: frozen.argsDigest,
      action_digest: frozen.digest,
      decision: {
        effect: decision.effect,
        rules: decision.rules,
        reason: decision.reason,
        risk: decision.risk,
        policy_digest: decision.policy_digest,
      },
      requirements: decision.requirements.map((r) => ({ ...r, satisfied: false })),
      reviews: [],
      granted_args: null,
      granted_digest: null,
      requested_at: isoTimestamp(now),
      expires_at: isoTimestamp(now + (decision.timeout_ms ?? this.defaultTimeoutMs)),
      on_timeout: decision.on_timeout,
      decided_at: null,
      decided_by: null,
      use_by: null,
      consumed_at: null,
      message: null,
      // Edits replace the whole args: over redacted args they would overwrite values the approver never saw.
      edits: decision.edits && (!redacted.changed || decision.edits_redacted),
      redacted: redacted.changed,
      deliveries: [],
      resume: options.resume ?? null,
      trace: options.trace ?? this.traceOf(options),
      bound_paths: [...frozen.boundPaths],
      nonce: frozen.nonce,
      superseded_by: null,
    };
  }

  private traceOf(options: AuthorizeOptions): Record<string, unknown> | null {
    const tp = (options as { span?: SpanLike }).span?.traceparent();
    return tp ? { traceparent: tp } : null;
  }

  /** The args to store and show, and whether the redact hook changed them (compared by JCS digest). */
  private redactArgs(
    action: Action,
    argsDigest: string,
    redactKey: Uint8Array | string,
    schemas: readonly Record<string, unknown>[],
    secretPaths: readonly string[],
  ): { args: unknown; changed: boolean } {
    // `redact: false` turns all redaction off explicitly.
    if (this.options.redact === false) return { args: action.args, changed: false };
    const mark = (v: string) => redactionMarker(v, redactKey);
    // Declared masking runs per schema (inputSchema and the adapter's secretsSchema, each with its own $refs);
    // suffix scoping uses the one schema, or both under allOf.
    const declare = (v: unknown): unknown => {
      let out = v;
      for (const inputSchema of schemas) out = maskDeclared(out, mark, { inputSchema });
      return maskDeclared(out, mark, { paths: secretPaths });
    };
    const scope =
      schemas.length === 0 ? {} : { inputSchema: schemas.length === 1 ? schemas[0] : { allOf: [...schemas] } };
    let args: unknown;
    try {
      // The guarantee first: declared secrets (schema annotations, policy secrets:) are masked in every shape.
      const masked = declare(structuredClone(action.args));
      const custom = this.options.redact;
      args = custom
        ? // A custom function sees the declared masking and cannot undo it: the gate re-applies it after.
          declare(custom(masked, action))
        : redactSecrets(masked, redactKey, scope);
    } catch (e) {
      this.log("warn", "redact threw; args are withheld", { error: errorType(e) });
      return { args: "[redacted]", changed: true };
    }
    let changed = true;
    try {
      changed = freezeArgs(args).digest !== argsDigest;
    } catch {
      changed = true;
    }
    return { args, changed };
  }

  /** The approval's lifetime, used as the default `use_by` window (DESIGN 4.1). */
  private useByMs(a: Approval): number {
    return Math.max(1, Date.parse(a.expires_at) - Date.parse(a.requested_at));
  }

  /** Read an approval and apply lazy expiry. */
  private async load(env: Env, id: string): Promise<Approval | null> {
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const a = await this.io(() => env.store.get(id));
      if (!a) return null;
      const next = expireIfDue(a, env.clock.now(), this.useByMs(a));
      if (!next) return a;
      const out = await this.io(() => env.store.update(next, a.version));
      if (isConflict(out)) continue;
      await this.finalize(env, out);
      return out;
    }
    throw new StoreFailure(new Error("too much contention on approval"));
  }

  // ---------------------------------------------------------------- approvers and delivery

  private resolveApprover(env: Env, name: string): { approver: Approver; spec: ApproverSpec | undefined } | null {
    const spec = env.policy.approvers.get(name);
    if (env.fake) {
      const fake = env.fake;
      return { approver: { name, kind: "code", review: (req, ctx) => fake.answer(req, ctx) }, spec };
    }
    const coded = this.approverMap.get(name);
    if (coded) return { approver: coded, spec };
    if (spec) {
      const ch =
        this.channelMap.get(spec.channel) ??
        (spec.channel === "cli" ? this.terminal() : undefined) ??
        (spec.channel === "console" ? this.consoleFromEnv() : undefined);
      return ch ? { approver: human(ch, { name }), spec } : null;
    }
    if (name === "default") {
      const ch = this.defaultChannel();
      return ch ? { approver: human(ch, { name }), spec } : null;
    }
    return null;
  }

  /** The Console channel built from `VIEWPORT_HITL_CONSOLE_URL` when no channels are configured (H4). */
  private implicitConsole: Channel | undefined;
  private terminalCache: Channel | null | undefined;
  private terminal(): Channel | undefined {
    if (this.terminalCache === undefined) this.terminalCache = terminalChannel();
    return this.terminalCache ?? undefined;
  }

  /**
   * The Console channel from `VIEWPORT_HITL_CONSOLE_URL`, only for a gate configured with no channels in code (an
   * env var never overrides code, FOUNDATIONS 7). A broken setting is reported and yields none (fail closed).
   */
  private consoleFromEnv(): Channel | undefined {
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
  private channelNamed(name: string): Channel | undefined {
    return this.channelMap.get(name) ?? (this.implicitConsole?.name === name ? this.implicitConsole : undefined);
  }

  private defaultChannel(): Channel | undefined {
    const named = this.options.defaultChannel;
    if (named !== undefined)
      return (
        this.channelMap.get(named) ??
        (named === "cli" ? this.terminal() : named === "console" ? this.consoleFromEnv() : undefined)
      );
    // No channels in code: Console from the environment, then the terminal on a TTY, else none (hitl.no_approver).
    if (this.channelMap.size === 0) return this.consoleFromEnv() ?? this.terminal();
    const cli = this.channelMap.get("cli") ?? this.terminal();
    if (cli) return cli;
    const all = [...this.channelMap.values()].filter((c) => c.deliver || c.prompt);
    return all.length === 1 ? all[0] : undefined;
  }

  private defaultChannelName(): string | undefined {
    return this.defaultChannel()?.name;
  }

  /**
   * Ask every unsatisfied requirement's approver. Code approvers answer now; humans are delivered to (once, recorded)
   * or prompted in place in wait mode. A requirement nobody can answer denies the approval (`hitl.no_approver`).
   */
  private async solicit(
    env: Env,
    approval: Approval,
    wait: boolean,
    signal: AbortSignal | undefined,
  ): Promise<Approval> {
    let current = approval;
    const names = [...new Set(current.requirements.filter((r) => !r.satisfied).map((r) => r.approver))];
    const ac = new AbortController();
    const onAbort = () => ac.abort(signal?.reason);
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      for (const name of names) {
        if (current.status !== "pending") break;
        const resolved = this.resolveApprover(env, name);
        if (!resolved) {
          return await this.denySystem(
            env,
            current,
            "hitl.no_approver",
            `No approver or channel is available for "${name}"`,
          );
        }
        // Signed links grant access to whoever holds them: only an approver whose own channel issues them gets them (H2/Low),
        // never a Slack or webhook delivery.
        const linkChannel = this.channelMap.get(
          resolved.spec?.channel ?? (name === "default" ? (this.defaultChannelName() ?? "") : ""),
        );
        const request =
          env.fake || resolved.approver.kind !== "human" || !linkChannel?.links
            ? approvalRequest(current, name, resolved.spec)
            : await this.withLinks(approvalRequest(current, name, resolved.spec), linkChannel);
        const ctx: ApproverContext = { approval: current, wait, signal: ac.signal, channels: this.channelMap };
        let result: ReviewInput | Deferred;
        try {
          result = await resolved.approver.review(request, ctx);
        } catch (e) {
          if (signal?.aborted) throw e;
          this.reportError(
            new HitlError("hitl.channel_failed", `Approver "${name}" failed: ${(e as Error)?.message ?? e}`, {
              cause: e,
            }),
          );
          return await this.denySystem(
            env,
            current,
            "hitl.no_approver",
            `The approval request could not be delivered to "${name}"`,
          );
        }
        if (isDeferred(result)) {
          if (result.deliveries.length > 0) current = await this.recordDeliveries(env, current, name, result);
          continue;
        }
        const review: ReviewInput =
          resolved.approver.kind === "code" && !env.fake
            ? { ...result, by: `auto:${name}` }
            : { ...result, by: result.by ?? `auto:${name}` };
        const out = await this.respondIn(env, current.id, review, {
          trusted: env.fake !== undefined,
          via: resolved.approver.kind === "code" ? "code" : "channel",
        });
        if (out.status === "not_found") break;
        current = out.approval;
        if (out.status === "rejected") this.log("warn", `review from ${review.by} was rejected`, { code: out.code });
      }
      return (await this.load(env, current.id)) ?? current;
    } finally {
      signal?.removeEventListener("abort", onAbort);
    }
  }

  /** Add signed response links from link-producing channels (`web`) so other channels can include them. */
  private async withLinks(request: ApprovalRequest, ch: Channel): Promise<ApprovalRequest> {
    try {
      const links = await ch.links?.(request);
      return links ? { ...request, links } : request;
    } catch (e) {
      this.reportError(new HitlError("hitl.channel_failed", `Could not sign ${ch.name} links`, { cause: e }));
      return request;
    }
  }

  private async recordDeliveries(
    env: Env,
    approval: Approval,
    approver: string,
    deferred: Deferred,
  ): Promise<Approval> {
    let a = approval;
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const at = isoTimestamp(env.clock.now());
      const next = {
        ...a,
        version: a.version + 1,
        deliveries: [...a.deliveries, ...deferred.deliveries.map((d) => ({ ...d, approver, at }))],
      };
      const out = await this.io(() => env.store.update(next, a.version));
      if (!isConflict(out)) return out;
      if (!out.current) return a;
      a = out.current;
    }
    return a;
  }

  /** Deny an approval for a system reason (no approver, undeliverable). */
  private async denySystem(env: Env, approval: Approval, code: string, message: string): Promise<Approval> {
    let a: Approval | null = approval;
    for (let i = 0; a && i < MAX_CAS_RETRIES; i++) {
      if (a.status !== "pending") return a;
      const next: Approval = {
        ...a,
        status: "denied",
        version: a.version + 1,
        decided_at: isoTimestamp(env.clock.now()),
        decided_by: "system",
        message,
        denied_code: code,
      };
      const out = await this.io(() => env.store.update(next, a?.version ?? 0));
      if (!isConflict(out)) {
        await this.finalize(env, out);
        return out;
      }
      a = out.current;
    }
    return a ?? approval;
  }

  // ---------------------------------------------------------------- waiting and settling

  private async waitForDecision(env: Env, id: string, signal: AbortSignal | undefined): Promise<Approval> {
    const min = env.fake ? 1 : (this.options.pollMs?.min ?? 50);
    const max = env.fake ? 5 : (this.options.pollMs?.max ?? 2000);
    let delay = min;
    const ac = new AbortController();
    const it = env.store.watch?.(id, ac.signal)[Symbol.asyncIterator]();
    let next: Promise<unknown> | undefined;
    const span = startSpan("viewport.hitl.approval.wait", { "viewport.hitl.approval_id": id });
    const statusEvery = parseDuration(this.options.statusInterval ?? "30s");
    let lastPull = env.clock.now();
    try {
      for (;;) {
        let a = await this.load(env, id);
        if (!a) throw new StoreFailure(new Error(`approval ${id} disappeared`));
        if (!isTerminal(a.status) && env.clock.now() - lastPull >= statusEvery) {
          lastPull = env.clock.now();
          a = (await this.pullStatus(env, a, signal)) ?? a;
        }
        if (isTerminal(a.status)) return a;
        if (signal?.aborted) throw signal.reason;
        // load() applied expiry, so the deadline is still ahead: sleep on the injected clock until it, a store push, or
        // the next poll (a fake clock fires all three only when advanced).
        const ms = Math.max(1, Math.min(delay, Date.parse(a.expires_at) - env.clock.now()));
        if (it && !next) next = it.next().catch(() => undefined);
        const tick = new AbortController();
        const sleepSignal = signal ? AbortSignal.any([signal, tick.signal]) : tick.signal;
        const slept = sleepOn(env.clock, ms, sleepSignal).then(
          () => false,
          (e: unknown) => {
            if (signal?.aborted) throw e;
            return false;
          },
        );
        let changed: boolean;
        try {
          changed = await Promise.race([slept, ...(next ? [next.then(() => true)] : [])]);
        } finally {
          tick.abort();
        }
        if (changed) next = undefined;
        delay = Math.min(delay * 2, max);
      }
    } finally {
      span.end();
      ac.abort();
      void it?.return?.(undefined)?.catch(() => undefined);
    }
  }

  /**
   * Status pull (Console H7): ask each delivery's channel (when it has `status`) for answers it holds, and apply
   * them through `respond` (idempotent by review id). Failures are logged; nothing is assumed. Returns the latest.
   */
  private async pullStatus(env: Env, approval: Approval, signal?: AbortSignal): Promise<Approval | null> {
    if (env.fake) return approval;
    let changed = false;
    for (const d of approval.deliveries) {
      const ch = this.channelNamed(d.channel);
      if (!ch?.status) continue;
      let reviews: readonly ReviewInput[];
      try {
        reviews = await ch.status(
          { approval_id: approval.id, digest: approval.granted_digest ?? approval.action_digest, delivery: d },
          signal ? { signal } : {},
        );
      } catch (e) {
        this.log("warn", `status pull from ${d.channel} failed`, { error: errorType(e), approval_id: approval.id });
        continue;
      }
      for (const review of reviews) {
        if (typeof review?.id !== "string" || review.id.length === 0) {
          this.log("warn", `${d.channel} returned a review without an id; ignored`, { approval_id: approval.id });
          continue;
        }
        try {
          const out = await this.respondIn(env, approval.id, review, { via: "channel" });
          if (out.status === "accepted") changed = true;
        } catch (e) {
          if (e instanceof StoreFailure) throw e;
          this.log("warn", `a review pulled from ${d.channel} was invalid`, { error: errorType(e) });
        }
      }
    }
    return changed ? this.load(env, approval.id) : approval;
  }

  /** Turn the stored approval into an Authorization: wait or suspend, then consume when approved. */
  private async settleApproval(
    env: Env,
    approval0: Approval,
    action: Action,
    frozen: Frozen,
    options: AuthorizeOptions & { wait: boolean },
    started: number,
    depth: number,
  ): Promise<Authorization> {
    let approval = approval0;
    const decisionOf = (a: Approval) => this.decisionFromRecord(a);
    if (approval.status === "pending" && options.wait)
      approval = await this.waitForDecision(env, approval.id, options.signal);
    if (approval.status === "pending") {
      return new Authorization({
        status: "pending",
        action,
        args: frozen.args,
        decision: decisionOf(approval),
        approval,
        message: `Waiting for approval ${approval.id}`,
      });
    }
    if (approval.status !== "approved") {
      const status = approval.status as AuthorizationStatus;
      return this.refuse(
        action,
        decisionOf(approval),
        (approval.denied_code as string | undefined) ?? undefined,
        this.refusalMessage(approval, decisionOf(approval), status),
        approval,
        status,
      );
    }
    if (options.consume === false) {
      const args = approval.granted_args ?? frozen.args;
      return new Authorization({
        status: "approved",
        action,
        args,
        decision: decisionOf(approval),
        approval,
        message: "",
      });
    }
    return this.consume(env, approval, action, frozen, options, started, depth);
  }

  private decisionFromRecord(a: Approval): Decision {
    return new Decision(
      {
        effect: a.decision.effect,
        rules: a.decision.rules,
        reason: a.decision.reason ?? "",
        risk: a.decision.risk,
        requirements: a.requirements,
        policy_digest: a.decision.policy_digest,
        limited: [],
        edits: a.edits,
        timeout_ms: Math.max(0, Date.parse(a.expires_at) - Date.parse(a.requested_at)),
        on_timeout: a.on_timeout,
      },
      [],
    );
  }

  /**
   * Consume (DESIGN 5.2), the last check before the side effect: (1) the args about to run digest to the approved
   * action, (2) the current policy re-evaluated with fresh facts still grants it, (3) limits are reserved, (4)
   * `consumed_at` is set with compare-and-set. A stale approval past `use_by` is asked again.
   */
  private async consume(
    env: Env,
    approval: Approval,
    action: Action,
    frozen: Frozen,
    options: AuthorizeOptions & { wait: boolean },
    started: number,
    depth: number,
  ): Promise<Authorization> {
    const pending = this.inflight.get(approval.id);
    if (pending) await Promise.all([...pending]);
    const now = env.clock.now();
    const decisionOf = () => this.decisionFromRecord(approval);
    if (approval.consumed_at !== null) {
      return this.refuse(action, decisionOf(), "hitl.already_used", "This approval was already used", approval);
    }
    if (approval.use_by !== null && now > Date.parse(approval.use_by)) {
      if (depth > 2)
        return this.refuse(
          action,
          decisionOf(),
          "hitl.approval_stale",
          "The approval was not used in time",
          approval,
          "expired",
        );
      const fresh = this.newApproval(
        env,
        action,
        frozen,
        this.evaluateWith(env, action, await this.facts(env, action, frozen), options),
        `${approval.idempotency_key}~${approval.id}`,
        options,
        await this.redactKeyFor(env, action.tenant),
      );
      const created = await this.io(() => env.store.createOrGet(fresh));
      const sup = await this.io(() =>
        env.store.update(
          { ...approval, version: approval.version + 1, superseded_by: created.approval.id },
          approval.version,
        ),
      );
      if (isConflict(sup)) this.log("debug", "superseding raced; continuing with the new approval");
      let next = created.approval;
      if (created.created) {
        await this.receipt(env, approvalEntry("approval_requested", next), true);
        next = await this.solicit(env, next, options.wait, options.signal);
      }
      return this.settleApproval(env, next, action, frozen, options, started, depth + 1);
    }
    // 1. The action presented now must be the approved one.
    let presented: string;
    try {
      presented = this.digestFor(action, approval);
    } catch {
      presented = "";
    }
    if (presented !== approval.action_digest && presented !== approval.granted_digest) {
      return this.refuse(
        action,
        decisionOf(),
        "hitl.digest_mismatch",
        "The action differs from what was approved",
        approval,
      );
    }
    const runArgs = approval.granted_args ?? frozen.args;
    const runAction: Action = { ...action, args: runArgs };
    // 2. Re-evaluate the current policy on what will run.
    const fresh = this.evaluateWith(
      env,
      runAction,
      await this.facts(env, runAction, this.freeze(env, runAction, approval.nonce), "approved", options.toolCallId),
      options,
    );
    await this.receipt(env, { ...decisionEntry(runAction, null, fresh, "consume"), approval_id: approval.id }, true);
    if (fresh.effect === "deny") {
      return this.refuse(runAction, fresh, "hitl.policy_changed", this.refusalMessage(null, fresh, "denied"), approval);
    }
    if (fresh.effect === "ask") {
      const pairs = (r: Requirement) => requirementRules(r).map((rule) => `${rule}\u0000${r.approver}`);
      const have = new Set(approval.requirements.flatMap(pairs));
      const added = fresh.requirements.filter((r) => pairs(r).some((p) => !have.has(p)));
      if (added.length > 0) {
        if (depth > 2)
          return this.refuse(
            runAction,
            fresh,
            "hitl.policy_changed",
            "The policy keeps changing; not approved",
            approval,
          );
        const reopened = await this.reopen(env, approval, added);
        const solicited = await this.solicit(env, reopened, options.wait, options.signal);
        return this.settleApproval(env, solicited, action, frozen, options, started, depth + 1);
      }
    }
    // 3. Reserve limits. Limits that triggered this ask were approved by a human: record without checking.
    const limited = new Set([
      ...fresh.limited,
      ...approval.decision.rules,
      ...approval.requirements.filter((r) => r.satisfied).flatMap(requirementRules),
    ]);
    const reserved = await this.reserve(env, runAction, fresh, limited);
    if (reserved === "exceeded") {
      if (depth > 2)
        return this.refuse(
          runAction,
          fresh,
          "hitl.limit_contention",
          "Limit usage changed while authorizing",
          approval,
        );
      const latest = (await this.load(env, approval.id)) ?? approval;
      return this.consume(env, latest, action, frozen, options, started, depth + 1);
    }
    // 4. Single use. The execution is recorded first, so a crash before the approval is marked used is recovered by
    // a re-entry under the same key (which then marks it).
    const put = await this.putExecution(
      env,
      options.executionKey,
      runAction,
      frozen.digest,
      this.decisionFromRecord(approval),
      approval.id,
      reserved,
      options.toolCallId,
      (options as { _explicitKey?: boolean })._explicitKey === true,
    );
    if (!put.created) {
      await this.releaseAll(env, reserved.ids);
      return this.reenter(env, put.execution, action, frozen);
    }
    const marked = await this.markUsed(env, approval, put.execution.key);
    if (marked === null) {
      await this.io(() => env.store.deleteExecution(put.execution.key));
      await this.releaseAll(env, reserved.ids);
      return this.refuse(action, decisionOf(), "hitl.already_used", "This approval was already used", approval);
    }
    return this.granted(env, put.execution, runAction, runArgs, this.decisionFromRecord(marked), marked);
  }

  /** CAS `consumed_at` (and the execution key that used it). Null when another execution already used it. */
  private async markUsed(env: Env, approval: Approval, key: string): Promise<Approval | null> {
    let current = approval;
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      if (current.consumed_at !== null) return current.execution_key === key ? current : null;
      if (current.status !== "approved") return null;
      const next = {
        ...current,
        version: current.version + 1,
        consumed_at: isoTimestamp(env.clock.now()),
        execution_key: key,
      };
      const out = await this.io(() => env.store.update(next, current.version));
      if (!isConflict(out)) return out;
      if (!out.current) return null;
      current = out.current;
    }
    throw new StoreFailure(new Error("too much contention consuming the approval"));
  }

  private async putExecution(
    env: Env,
    key: string | undefined,
    action: Action,
    digest: string,
    decision: Decision,
    approvalId: string | null,
    reservations: { ids: readonly string[]; held: readonly HeldReservation[] },
    toolCallId?: string,
    reentrant = false,
  ): Promise<{ execution: Execution; created: boolean }> {
    const fields = actionFields(action, null);
    const execution: Execution = {
      key: key ?? this.ids.next("exe"),
      approval_id: approvalId,
      action_digest: digest,
      reservations: [...reservations.ids],
      held: [...reservations.held],
      status: "consumed",
      consumed_at: isoTimestamp(env.clock.now()),
      owner: newId("own"),
      lease_until: env.clock.now() + this.executionLeaseMs,
      reentrant,
      decision: {
        effect: decision.effect,
        rules: [...decision.rules],
        reason: decision.reason,
        risk: decision.risk,
        policy_digest: decision.policy_digest,
      },
      action: {
        ...(fields.action as Execution["action"]),
        ...(fields.tenant !== undefined ? { tenant: fields.tenant } : {}),
      },
      history: historyFor(env.policy.invariants, action, toolCallId),
    };
    // F3: write-ahead history while the store is up: a pending entry per scope, finalized at settle. Written before
    // the execution record, which remembers whether it landed (wal); if not, settle appends instead (and a lost
    // append taints the scope).
    if (execution.history && env.policy.invariants.length > 0) {
      const h = execution.history;
      let landed = true;
      for (const scope of h.scopes) {
        try {
          await env.store.appendHistory(
            {
              id: `wal:${execution.key}:${scope}`,
              scope,
              at: env.clock.now(),
              event: { ...h.event, pending: true, execution_key: execution.key },
            },
            {
              now: env.clock.now(),
              maxEntries: this.options.invariants?.maxEntries ?? DEFAULT_HISTORY_MAX_ENTRIES,
              retentionMs: this.options.invariants?.retention ? parseDuration(this.options.invariants.retention) : null,
            },
          );
        } catch (e) {
          landed = false;
          this.log("warn", "write-ahead history failed; it is appended at settle", { error: errorType(e) });
          break;
        }
      }
      if (landed) execution.wal = true;
    }
    let put: { execution: Execution; created: boolean };
    try {
      put = await env.store.putExecution(execution, { leaseMs: this.executionLeaseMs });
    } catch (e) {
      await this.releaseAll(env, reservations.ids);
      throw new StoreFailure(e);
    }
    // M1: reservations of a consumed execution do not expire while it is unsettled.
    if (put.created && env.store.hold) {
      for (const id of reservations.ids) {
        try {
          await env.store.hold(id);
        } catch (e) {
          this.log("warn", "could not hold a reservation; settle and sweep still commit it", { error: errorType(e) });
        }
      }
    }
    return put;
  }

  /** A consume under an existing execution key: the same grant, no new reservations, no single-use re-check. */
  private async reenter(env: Env, execution0: Execution, action: Action, frozen: Frozen): Promise<Authorization> {
    let execution = execution0;
    const decision = new Decision(
      {
        effect: execution.decision.effect,
        rules: execution.decision.rules,
        reason: execution.decision.reason ?? "",
        risk: execution.decision.risk,
        requirements: [],
        policy_digest: execution.decision.policy_digest,
        limited: [],
        edits: false,
        timeout_ms: null,
        on_timeout: "deny",
      },
      [],
    );
    if (execution.action_digest !== frozen.digest || (execution.action.tenant ?? null) !== (action.tenant ?? null)) {
      return this.refuse(
        action,
        decision,
        "hitl.execution_key_mismatch",
        "This execution key was used for a different action",
      );
    }
    // A settled execution already ran: re-granting it would turn a replay into a second side effect.
    if (execution.status === "settled") {
      return this.refuse(
        action,
        decision,
        "hitl.already_used",
        execution.approval_id ? "This approval was already used" : "This execution already ran and was settled",
      );
    }
    // C1: a key the gate derived is held by one caller at a time. While its lease is live a second consume is refused
    // (retryable); after the lease, the next consume takes it over by compare-and-set (exactly one wins).
    if (execution.reentrant !== true) {
      // The store decides whether the lease ran out (on its own clock where it has one, N3).
      const take = env.store.takeoverExecution;
      const taken = take
        ? await this.io(() =>
            take.call(env.store, execution.key, execution.owner ?? null, newId("own"), this.executionLeaseMs, {
              now: env.clock.now(),
              expired: true,
            }),
          )
        : null;
      if (!taken)
        return this.refuse(
          action,
          decision,
          "hitl.execution_in_progress",
          "This call is already executing elsewhere; retry after it settles",
        );
      execution = taken;
    }
    if (execution.approval_id === null) return this.granted(env, execution, action, frozen.args, decision, null);
    const approval = await this.io(() => env.store.get(execution.approval_id as string));
    const marked = approval ? await this.markUsed(env, approval, execution.key) : null;
    if (!marked) {
      if (execution.status === "consumed") {
        await this.io(() => env.store.deleteExecution(execution.key));
        await this.releaseAll(env, execution.reservations);
      }
      return this.refuse(action, decision, "hitl.already_used", "This approval was already used", approval);
    }
    return this.granted(
      env,
      execution,
      action,
      marked.granted_args ?? frozen.args,
      this.decisionFromRecord(marked),
      marked,
    );
  }

  /** New requirements appeared at consume: back to pending until they are met (an edit never inherits approval). */
  private async reopen(env: Env, approval: Approval, added: readonly Requirement[]): Promise<Approval> {
    let a = approval;
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const next: Approval = {
        ...a,
        status: "pending",
        version: a.version + 1,
        requirements: [...a.requirements, ...added.map((r) => ({ ...r, satisfied: false }))],
        decided_at: null,
        decided_by: null,
        use_by: null,
        expires_at: isoTimestamp(env.clock.now() + this.useByMs(a)),
      };
      const out = await this.io(() => env.store.update(next, a.version));
      if (!isConflict(out)) return out;
      if (!out.current) throw new StoreFailure(new Error("approval disappeared"));
      a = out.current;
    }
    throw new StoreFailure(new Error("too much contention reopening the approval"));
  }

  /** Reserve every limit whose rule matches. Returns reservation ids, or `exceeded` after releasing them. */
  private async reserve(
    env: Env,
    action: Action,
    decision: Decision,
    approvedLimits: ReadonlySet<string> = new Set(),
  ): Promise<{ ids: string[]; held: HeldReservation[] } | "exceeded"> {
    const ids: string[] = [];
    const held: HeldReservation[] = [];
    const now = env.clock.now();
    for (const rule of env.policy.rules) {
      if (!rule.limit || !ruleScopeMatches(rule, action)) continue;
      const amount = limitAmount(rule, action) ?? 0;
      const unchecked = rule.effect === "allow" || decision.limited.includes(rule.id) || approvedLimits.has(rule.id);
      const limit = rule.limit;
      let r: Awaited<ReturnType<HitlStore["reserve"]>>;
      try {
        r = await env.store.reserve({
          key: this.limitKey(rule, action),
          amount,
          max: unchecked ? Number.POSITIVE_INFINITY : limit.max,
          windowMs: limit.perMs,
          ttlMs: this.reservationTtlMs,
          now,
        });
      } catch (e) {
        await this.releaseAll(env, ids);
        throw new StoreFailure(e);
      }
      if (!r.ok) {
        await this.releaseAll(env, ids);
        return "exceeded";
      }
      ids.push(r.id);
      held.push({ id: r.id, key: this.limitKey(rule, action), amount, at: now });
    }
    if (env.policy.invariants.length > 0) {
      let inv: { ids: string[]; exceeded: boolean; held: HeldReservation[] };
      try {
        inv = await reserveInvariants(
          env.store,
          env.policy.invariants,
          action,
          now,
          this.reservationTtlMs,
          approvedLimits,
        );
      } catch (e) {
        await this.releaseAll(env, ids);
        throw new StoreFailure(e);
      }
      ids.push(...inv.ids);
      held.push(...inv.held);
      if (inv.exceeded) {
        await this.releaseAll(env, ids);
        return "exceeded";
      }
    }
    return { ids, held };
  }

  /** Append invariant history; a failure is reported, never thrown (the outcome already happened). */
  /**
   * Append invariant history. The outcome already happened, so a failure never changes it: the first attempt is
   * inline, then retries run in the background with backoff on the clock, and a final failure is reported as
   * `hitl.history_lost` to onError and to the event sink (later invariant checks may not see this event).
   */
  private async remember(
    env: Env,
    enabled: boolean,
    write: (options: HistoryOptions) => Promise<void>,
    about: { tool: string; call_id?: string; scopes: readonly string[] },
  ): Promise<void> {
    if (!enabled) return;
    const opts = {
      maxEntries: this.options.invariants?.maxEntries ?? DEFAULT_HISTORY_MAX_ENTRIES,
      retentionMs: this.options.invariants?.retention ? parseDuration(this.options.invariants.retention) : null,
    };
    try {
      await write(opts);
      return;
    } catch (e) {
      this.log("warn", "invariant history could not be written; retrying", { error: errorType(e) });
    }
    this.track(
      (async () => {
        let delay = 100;
        let last: unknown;
        for (let attempt = 2; attempt <= 4; attempt++) {
          await sleepOn(env.clock, delay).catch(() => undefined);
          delay *= 2;
          try {
            await write(opts);
            return;
          } catch (e) {
            last = e;
          }
        }
        // R4: the scopes it was for are tainted, so their invariants deny until an operator clears them.
        for (const scope of about.scopes) this.taintedScopes.add(scope);
        // F3: the taint must reach the store for other processes; the same outage may block it, so retry with
        // backoff on the clock (1 s doubling to 60 s, 12 attempts) until it lands.
        if (env.store.taint) {
          const taint = env.store.taint.bind(env.store);
          this.track(
            (async () => {
              let wait = 1000;
              for (let attempt = 0; attempt < 12; attempt++) {
                try {
                  for (const scope of about.scopes) await taint(scope, "hitl.history_lost");
                  return;
                } catch (e) {
                  this.log("warn", "could not record a history taint in the store; retrying", { error: errorType(e) });
                }
                await sleepOn(env.clock, wait).catch(() => undefined);
                wait = Math.min(wait * 2, 60_000);
              }
            })(),
          );
        }
        this.reportError(
          new HitlError("hitl.history_lost", "Invariant history for an action was lost after retries", {
            cause: last,
            details: {
              tool: about.tool,
              ...(about.call_id ? { call_id: about.call_id } : {}),
              scopes: [...about.scopes],
            },
          }),
        );
        try {
          const event = {
            type: "hitl.history_lost",
            tool_name: about.tool,
            ...(about.call_id ? { call_id: about.call_id } : {}),
          };
          emit(event as unknown as Parameters<typeof emit>[0], this.options.sink ? { sink: this.options.sink } : {});
        } catch {
          // a broken sink never changes an outcome
        }
      })(),
    );
  }

  private async releaseAll(env: Env, ids: readonly string[]): Promise<void> {
    for (const id of ids) {
      try {
        await env.store.release(id);
      } catch (e) {
        this.log("warn", "could not release a limit reservation; it expires on its own", { error: errorType(e) });
      }
    }
  }

  /**
   * Extend a derived key's lease while its owner still holds it (N2): compare-and-set on the owner. Returns false when
   * the lease was lost (taken over, settled or unknown).
   */
  async renew(key: string, options: { owner: string }): Promise<boolean> {
    return this.renewFor(this.env(), key, options.owner);
  }

  private async renewFor(env: Env, key: string, owner: string): Promise<boolean> {
    return (await this.tryRenew(env, key, owner)) === "renewed";
  }

  /** `lost` is definite (another owner, settled, unknown, or no takeover support); `error` is worth retrying. */
  private async tryRenew(env: Env, key: string, owner: string): Promise<"renewed" | "lost" | "error"> {
    const take = env.store.takeoverExecution;
    if (!take) return "lost";
    try {
      const renewed = await take.call(env.store, key, owner, owner, this.executionLeaseMs, {
        now: env.clock.now(),
        expired: false,
      });
      return renewed !== null ? "renewed" : "lost";
    } catch (e) {
      this.log("warn", "could not renew an execution lease; retrying", { error: errorType(e) });
      return "error";
    }
  }

  /**
   * F3: finalize the execution's write-ahead entries in place. True when every scope's entry was finalized; false when
   * any was missing (it is appended instead). A store error leaves them pending, which stays conservative.
   */
  private async finalizeHistory(env: Env, exec: Execution, ok: boolean): Promise<boolean> {
    const h = exec.history;
    if (!h || !env.store.updateHistory || exec.wal !== true) return false;
    const event = { ...h.event, ok };
    try {
      for (const scope of h.scopes)
        if (!(await env.store.updateHistory(`wal:${exec.key}:${scope}`, event))) return false;
      return true;
    } catch (e) {
      this.log("warn", "could not finalize write-ahead history; it stays pending (conservative)", {
        error: errorType(e),
      });
      return true;
    }
  }

  /**
   * Renew every `executionLease / 3` on the clock until stopped or the lease is lost (R2: a failed renewal is retried
   * with backoff until the lease would end; only a definite loss or completion stops it). Returns the stop function.
   */
  private keepAlive(env: Env, key: string, owner: string): () => void {
    const stop = new AbortController();
    const every = Math.max(1, Math.floor(this.executionLeaseMs / 3));
    this.track(
      (async () => {
        let leaseEnd = env.clock.now() + this.executionLeaseMs;
        let wait = every;
        let backoff = Math.min(1000, every);
        for (;;) {
          try {
            await sleepOn(env.clock, wait, stop.signal);
          } catch {
            return;
          }
          if (stop.signal.aborted) return;
          const r = await this.tryRenew(env, key, owner);
          if (r === "lost") return;
          if (r === "renewed") {
            leaseEnd = env.clock.now() + this.executionLeaseMs;
            wait = every;
            backoff = Math.min(1000, every);
            continue;
          }
          const left = leaseEnd - env.clock.now();
          if (left <= 0) return;
          wait = Math.max(1, Math.min(backoff, left));
          backoff = Math.min(backoff * 2, every);
        }
      })(),
    );
    return () => stop.abort();
  }

  private granted(
    env: Env,
    execution: Execution,
    action: Action,
    args: unknown,
    decision: Decision,
    approval: Approval | null,
  ): Authorization {
    void env;
    return new Authorization({
      status: approval ? "approved" : "allowed",
      action,
      args,
      decision,
      approval,
      message: "",
      consumed: true,
      executionKey: execution.key,
      ...(execution.reentrant !== true && execution.owner !== undefined
        ? {
            renew: () => this.renewFor(env, execution.key, execution.owner as string),
            keepAlive: () => this.keepAlive(env, execution.key, execution.owner as string),
          }
        : {}),
      settle: async (ok, error) => {
        await this.settle(execution.key, {
          tenant: execution.action.tenant ?? null,
          ...(execution.reentrant !== true && execution.owner !== undefined ? { owner: execution.owner } : {}),
          ok,
          ...(!ok && error !== undefined ? { errorType: errorType(error) } : {}),
        });
      },
    });
  }

  /**
   * Settle an execution (D1): commit (ok) or release (failed) its reservations, append invariant history and write
   * the `executed` receipt, exactly once across processes sharing the store. Idempotent: `changed` is false when it
   * was already settled. Unknown key: `HitlError("hitl.unknown_execution")`.
   */
  async settle(
    key: string,
    outcome: { ok: boolean; errorType?: string; tenant?: string | null; owner?: string },
  ): Promise<{ execution: Execution; changed: boolean; reason?: string }> {
    return this.settleAs(key, outcome, false);
  }

  /**
   * Settle under the owner rule (N2): an execution under a key the gate derived is settled only by its current owner
   * (the Authorization passes it). A non-owner gets `changed: false, reason: "hitl.execution_lost"`, reported to
   * onError, so a stale holder never releases or fails the winner's execution. `system` (sweep) bypasses it.
   */
  private async settleAs(
    key: string,
    outcome: { ok: boolean; errorType?: string; tenant?: string | null; owner?: string },
    system: boolean,
  ): Promise<{ execution: Execution; changed: boolean; reason?: string }> {
    const env = this.env();
    let out: { execution: Execution; changed: boolean } | null;
    let found: Execution | null;
    // Execution keys are tenant-scoped: another tenant's key is unknown here, never settled.
    try {
      found = await env.store.getExecution(key);
      if (found && (found.action.tenant ?? null) !== (outcome.tenant ?? null))
        throw new HitlError("hitl.unknown_execution", `No execution ${key}`);
    } catch (e) {
      if (e instanceof HitlError) throw e;
      throw new HitlError("hitl.store_unavailable", "The approval store is unavailable", { cause: e });
    }
    const leased = found !== null && found.reentrant !== true && !system;
    const lost = (execution: Execution) => {
      this.reportError(
        new HitlError("hitl.execution_lost", `This process no longer holds execution ${key}; its settle is refused`, {
          details: { execution_key: key },
        }),
      );
      return { execution, changed: false, reason: "hitl.execution_lost" };
    };
    if (leased && found?.status === "consumed" && (outcome.owner === undefined || outcome.owner !== found.owner))
      return lost(found);
    try {
      out = await env.store.settleExecution(key, {
        ok: outcome.ok,
        settled_at: isoTimestamp(env.clock.now()),
        ...(outcome.errorType !== undefined ? { error_type: outcome.errorType } : {}),
        ...(leased && outcome.owner !== undefined ? { owner: outcome.owner } : {}),
        ...(system ? { lease_expired_by: env.clock.now() } : {}),
      });
    } catch (e) {
      throw new HitlError("hitl.store_unavailable", "The approval store is unavailable", { cause: e });
    }
    if (!out) throw new HitlError("hitl.unknown_execution", `No execution ${key}`);
    if (!out.changed && leased && out.execution.status === "consumed") return lost(out.execution);
    if (!out.changed) return out;
    const exec = out.execution;
    // M1: an effect that ran (ok), or may have run (sweep of an unsettled execution), counts.
    const commit = outcome.ok || outcome.errorType === "hitl.unsettled";
    for (const id of exec.reservations) {
      try {
        if (commit)
          await env.store.commit(
            id,
            env.clock.now(),
            exec.held?.find((h) => h.id === id),
          );
        else await env.store.release(id);
      } catch (e) {
        this.log("warn", "limit reservation could not be settled; it expires on its own", { error: errorType(e) });
      }
    }
    if (exec.history && (await this.finalizeHistory(env, exec, outcome.ok))) {
      // finalized in place
    } else if (exec.history) {
      const h = exec.history;
      await this.remember(
        env,
        true,
        (opts) => appendHistoryEvent(env.store, h, outcome.ok, env.clock.now(), this.ids, opts),
        {
          tool: exec.action.tool,
          ...(exec.action.call_id !== undefined ? { call_id: exec.action.call_id } : {}),
          scopes: h.scopes,
        },
      );
    }
    await this.executedReceipt(env, exec, outcome.ok, outcome.errorType);
    return out;
  }

  /** The `executed` entry cannot fail the call (the side effect happened): retried, then `hitl.receipt_lost`. */
  private async executedReceipt(
    env: Env,
    exec: Execution,
    ok: boolean,
    errorTypeName: string | undefined,
  ): Promise<void> {
    if (!env.receipts) return;
    const { tenant, ...action } = exec.action;
    const entry: ReceiptEntry = {
      kind: "executed",
      action,
      ...(tenant !== undefined ? { tenant } : {}),
      ...(exec.approval_id ? { approval_id: exec.approval_id } : {}),
      execution_key: exec.key,
      ok,
      ...(!ok && errorTypeName !== undefined ? { error_type: errorTypeName } : {}),
    };
    try {
      await env.receipts.append(entry, { attempts: 4, backoffMs: 25 });
    } catch (e) {
      this.reportError(new HitlError("hitl.receipt_lost", "The executed receipt could not be written", { cause: e }));
    }
  }

  /** After every terminal transition: receipt, hooks, channel updates, grants. Hooks never change outcomes. */
  private async finalize(env: Env, a: Approval, receiptsWritten?: () => void): Promise<void> {
    if (!isTerminal(a.status)) return;
    await this.receipt(env, approvalEntry("approval_decided", a), false);
    receiptsWritten?.();
    if (a.status === "approved") await this.rememberGrants(env, a);
    for (const hook of this.decidedHooks) {
      try {
        await hook(structuredClone(a));
      } catch (e) {
        this.log("warn", "an on_decided hook threw; retrying", { error: errorType(e), approval_id: a.id });
        this.track(this.retryHook(env, hook, a, e));
      }
    }
    if (env.fake) return;
    const byChannel = new Map<string, typeof a.deliveries>();
    for (const d of a.deliveries) byChannel.set(d.channel, [...(byChannel.get(d.channel) ?? []), d]);
    for (const [name, deliveries] of byChannel) {
      const ch = this.channelNamed(name);
      if (!ch?.update) continue;
      try {
        await ch.update(a, deliveries);
      } catch (e) {
        this.reportError(new HitlError("hitl.channel_failed", `Could not update the ${name} message`, { cause: e }));
      }
    }
  }

  private readonly background = new Set<Promise<void>>();
  /** In-process responds still writing receipts, by approval id (see `respondIn`). */
  private readonly inflight = new Map<string, Set<Promise<void>>>();

  /** Mark receipts for `id` as being written; call the returned function when they are (idempotent). */
  private recording(id: string): () => void {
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

  private track(p: Promise<void>): void {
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
  private async retryHook(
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

  private async rememberGrants(env: Env, a: Approval): Promise<void> {
    const ungrantable = a.requirements.find((q) =>
      requirementRules(q).some((id) => env.policy.rules.find((r) => r.id === id)?.grants === false),
    );
    for (const r of a.reviews) {
      if (r.answer !== "approve" || !r.remember) continue;
      if (ungrantable) {
        this.log("warn", `rule ${ungrantable.rule} says grants: false; the approval is not remembered`, {
          approval_id: a.id,
        });
        continue;
      }
      try {
        // N1: a grant covers only what this reviewer's own review satisfied (never what others approved).
        const { assigned } = assignReviews(a, {
          approvers: env.policy.approvers,
          defaultChannel: this.defaultChannelName(),
          codeApprovers: new Set(this.approverMap.keys()),
          hostReviewed: this.hostReviewed(env),
        });
        const slot = assigned.get(r.id);
        const own = slot === undefined ? [] : slot === -1 ? a.requirements : [a.requirements[slot] as Requirement];
        const grant = grantFrom(a, r.remember, this.ids.next("grt"), env.clock.now(), own);
        if (grant) await env.store.putGrant(grant);
        else
          this.log("warn", "nothing to remember: no key for the scope, or no quorum-1 requirement this review met", {
            approval_id: a.id,
            scope: r.remember.scope,
          });
      } catch (e) {
        this.log("warn", "could not store a grant", { error: errorType(e) });
      }
    }
  }

  // ---------------------------------------------------------------- respond, cancel, read

  /**
   * Record one answer. Compare-and-set, idempotent by `review.id`. Returns `accepted`, `duplicate`, `conflict`
   * (someone already decided), `rejected` (not a member, self approval, wrong digest, expired) or `not_found`.
   */
  async respond(approvalId: string, review: ReviewInput, options: RespondOptions = {}): Promise<RespondResult> {
    return this.respondIn(this.env(), approvalId, review, options);
  }

  private async respondIn(
    env0: Env,
    approvalId: string,
    input: ReviewInput,
    options: RespondOptions,
  ): Promise<RespondResult> {
    if (!isPlainObject(input) || !["approve", "deny", "escalate"].includes(input.answer as string)) {
      throw new HitlError("hitl.review_invalid", "a review needs answer: approve, deny or escalate");
    }
    if (typeof input.by !== "string" || input.by.length === 0) {
      throw new HitlError(
        "hitl.review_invalid",
        'a review needs `by`, the identity of who answered (e.g. "slack:U01ABC")',
      );
    }
    const reviewId = input.id ?? this.ids.next("rev");
    let env = env0;
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const a = await this.load(env, approvalId);
      if (!a) return { status: "not_found" };
      // Membership, edits and re-evaluation use the policy of the approval's own tenant.
      if (!this.policyValue && env.tenant !== a.tenant) {
        try {
          env = await this.envFor(a.tenant);
        } catch (e) {
          if (!(e instanceof PolicyUnavailable)) throw e;
          const err = this.policyUnavailable(e);
          return { status: "rejected", approval: a, code: err.code, message: err.message };
        }
      }
      // H3: only reviewer-owned fields are taken from the input; server fields (decided_via, eligible_for,
      // edit_digest, at, anything else) are the gate's own.
      const review: Review = {
        id: reviewId,
        answer: input.answer,
        by: input.by,
        digest: typeof input.digest === "string" ? input.digest : (a.granted_digest ?? a.action_digest),
        ...(typeof input.reason === "string" ? { reason: input.reason } : {}),
        ...(typeof input.message === "string" ? { message: input.message } : {}),
        ...(input.edited_args !== undefined ? { edited_args: input.edited_args } : {}),
        ...(input.remember !== undefined ? { remember: input.remember } : {}),
        ...(options.forApprover !== undefined ? { for_approver: options.forApprover } : {}),
        ...(options.via !== undefined
          ? { decided_via: options.via }
          : options.trusted
            ? { decided_via: "resume_payload" }
            : {}),
      } as Review;
      if (review.answer === "approve" && review.edited_args !== undefined && a.redacted === true && !a.edits) {
        const message = "Edits are refused: the approver saw redacted args (a rule allows it with edits: redacted)";
        await this.receipt(env, responseEntry(a, review, "hitl.edits_redacted"), false);
        return { status: "rejected", approval: a, code: "hitl.edits_redacted", message };
      }
      let edit: Parameters<typeof applyReview>[2]["edit"];
      if (review.answer === "approve" && review.edited_args !== undefined && a.edits) {
        try {
          const f = freezeArgs(review.edited_args);
          const edited: Action = { ...a.action, args: f.args };
          const digest = actionDigest(edited, f.digest, a.bound_paths, a.nonce ?? undefined);
          const d = this.evaluateWith(
            env,
            edited,
            await this.facts(env, edited, {
              action: edited,
              args: f.args,
              argsDigest: f.digest,
              digest,
              nonce: a.nonce,
              boundPaths: a.bound_paths,
            }),
          );
          edit = { args: f.args, digest, effect: d.effect, requirements: d.requirements, reason: d.reason };
        } catch (e) {
          if (e instanceof StoreFailure) throw e;
          return {
            status: "rejected",
            approval: a,
            code: "hitl.invalid_args",
            message: `Edited args are not valid JSON: ${(e as Error).message}`,
          };
        }
      }
      const actorId = a.action.actor?.id;
      let reviewerIdentity: string | null;
      let actorIdentity: string | null;
      try {
        reviewerIdentity = await this.identity(env, review.by);
        actorIdentity = actorId !== undefined ? await this.identity(env, actorId) : null;
      } catch (e) {
        if (!(e instanceof IdentityUnavailable)) throw e;
        // H4: who answered cannot be established, so self-approval and membership cannot be checked: reject.
        await this.receipt(env, responseEntry(a, review, "hitl.identity_unavailable"), false);
        return { status: "rejected", approval: a, code: "hitl.identity_unavailable", message: e.message };
      }
      const ctx = {
        now: env.clock.now(),
        approvers: env.policy.approvers,
        defaultChannel: this.defaultChannelName(),
        codeApprovers: new Set(this.approverMap.keys()),
        reviewerIdentity,
        actorIdentity,
        trusted: options.trusted === true,
        useByMs: this.useByMs(a),
        hostReviewed: this.hostReviewed(env),
        ...(edit ? { edit } : {}),
      };
      let outcome = applyReview(a, review, ctx);
      // D3: the host reviewer is asked only after HITL's own checks (digest, expiry, self-approval, declared
      // membership) passed with every host-governed approver provisionally eligible.
      if (ctx.hostReviewed.size > 0 && !ctx.trusted) {
        const names = [...new Set(a.requirements.map((r) => r.approver))].filter((n) => ctx.hostReviewed.has(n));
        const pre = applyReview(a, review, { ...ctx, eligibility: new Map(names.map((n) => [n, true])) });
        if (pre.kind === "accepted") {
          const eligibility = new Map<string, boolean>();
          for (const n of names) eligibility.set(n, await this.askReviewer(env, n, review.by, a));
          outcome = applyReview(a, review, { ...ctx, eligibility });
        } else outcome = pre;
      }
      if (outcome.kind === "duplicate") return { status: "duplicate", approval: outcome.approval };
      if (outcome.kind === "conflict")
        return { status: "conflict", approval: outcome.approval, code: outcome.code, message: outcome.message };
      if (outcome.kind === "rejected") {
        await this.receipt(env, responseEntry(a, review, outcome.code), false);
        return { status: "rejected", approval: outcome.approval, code: outcome.code, message: outcome.message };
      }
      // Registered before the write is visible: a consume in this process waits for these receipts, so the chain
      // reads approval_response, approval_decided, then the consume's decision.
      const done = this.recording(approvalId);
      try {
        const out = await this.io(() => env.store.update(outcome.approval, a.version));
        if (isConflict(out)) continue;
        await this.receipt(env, responseEntry(out, review), false);
        if (outcome.decided) await this.finalize(env, out, done);
        return { status: "accepted", approval: out, decided: outcome.decided };
      } finally {
        done();
      }
    }
    const latest = await this.load(env, approvalId);
    if (!latest) return { status: "not_found" };
    return {
      status: "conflict",
      approval: latest,
      code: "hitl.contention",
      message: "Too many concurrent answers; try again",
    };
  }

  private hostReviewed(env: Env): Set<string> {
    const out = new Set<string>();
    if (!this.options.reviewer) return out;
    for (const a of env.policy.approvers.values())
      if (a.permission !== undefined || (a.members?.length ?? 0) > 0) out.add(a.name);
    return out;
  }

  /** The host reviewer's yes; an error, timeout or anything but `true` is a no. */
  private async askReviewer(env: Env, name: string, identity: string, approval: Approval): Promise<boolean> {
    const reviewer = this.options.reviewer;
    if (!reviewer) return false;
    const spec = env.policy.approvers.get(name);
    const ref: ApproverRef = {
      name,
      ...(spec?.permission !== undefined ? { permission: spec.permission } : {}),
      ...(spec?.members ? { members: spec.members } : {}),
    };
    const stop = new AbortController();
    try {
      const timedOut = sleepOn(env.clock, this.options.reviewerTimeoutMs ?? 5000, stop.signal).then(
        () => TIMED_OUT,
        () => TIMED_OUT,
      );
      const v = await Promise.race([
        Promise.resolve().then(() => reviewer(ref, identity, structuredClone(approval))),
        timedOut,
      ]);
      if (v === TIMED_OUT) {
        this.log("warn", "the reviewer timed out; the review is rejected", { approver: name });
        return false;
      }
      return v === true;
    } catch (e) {
      this.log("warn", "the reviewer threw; the review is rejected", { approver: name, error: errorType(e) });
      return false;
    } finally {
      stop.abort();
    }
  }

  /**
   * The canonical person behind a principal. Without a resolver, raw ids are compared (best effort). A resolver
   * function that throws, returns anything but a non-empty string, or exceeds `identitiesTimeoutMs` fails the review
   * (H4): it never falls back to raw ids. A map without an entry for the principal means the raw id.
   */
  private async identity(env: Env, principal: string): Promise<string> {
    const r = this.options.identities;
    if (!r) return principal;
    if (typeof r !== "function") {
      const v = r[principal];
      return typeof v === "string" && v.length > 0 ? v : principal;
    }
    const stop = new AbortController();
    try {
      const timedOut = sleepOn(env.clock, this.options.identitiesTimeoutMs ?? 5000, stop.signal).then(
        () => TIMED_OUT,
        () => TIMED_OUT,
      );
      const v = await Promise.race([Promise.resolve().then(() => r(principal)), timedOut]);
      if (v === TIMED_OUT) throw new IdentityUnavailable("The identities resolver timed out");
      if (typeof v !== "string" || v.length === 0)
        throw new IdentityUnavailable("The identities resolver returned no identity");
      return v;
    } catch (e) {
      if (e instanceof IdentityUnavailable) throw e;
      this.log("warn", "the identities resolver threw; the review is rejected", { error: errorType(e) });
      throw new IdentityUnavailable("The identities resolver failed");
    } finally {
      stop.abort();
    }
  }

  /** Cancel a pending approval. Terminal approvals are returned unchanged. */
  async cancel(approvalId: string, reason: string, by = "system"): Promise<Approval> {
    const env = this.env();
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const a = await this.loadOrThrow(env, approvalId);
      const next = cancelTransition(a, reason, env.clock.now(), by);
      if (!next) return a;
      const out = await this.io(() => env.store.update(next, a.version));
      if (isConflict(out)) continue;
      await this.finalize(env, out);
      return out;
    }
    throw new HitlError("hitl.contention", "Could not cancel under contention; try again");
  }

  private async loadOrThrow(env: Env, id: string): Promise<Approval> {
    let a: Approval | null;
    try {
      a = await this.load(env, id);
    } catch (e) {
      throw new HitlError("hitl.store_unavailable", "The approval store is unavailable", {
        cause: e instanceof StoreFailure ? e.cause : e,
      });
    }
    if (!a) throw new HitlError("hitl.not_found", `No approval ${id}`);
    return a;
  }

  /** Read one approval (lazy expiry applied). */
  async get(approvalId: string): Promise<Approval | null> {
    try {
      return await this.load(this.env(), approvalId);
    } catch (e) {
      throw new HitlError("hitl.store_unavailable", "The approval store is unavailable", {
        cause: e instanceof StoreFailure ? e.cause : e,
      });
    }
  }

  /** Pending approvals, newest first, across pages. */
  async *pending(query: Omit<ApprovalQuery, "status" | "cursor"> = {}): AsyncGenerator<Approval> {
    const env = this.env();
    let cursor: string | null = null;
    do {
      const page = await env.store.list({ ...query, status: "pending", cursor });
      for (const a of page.items) {
        const fresh = await this.load(env, a.id);
        if (fresh?.status === "pending") yield fresh;
      }
      cursor = page.next;
    } while (cursor !== null);
  }

  /** Expire overdue approvals now (lazy expiry makes this optional). Returns how many changed. */
  async sweep(limit = 500): Promise<number> {
    const env = this.env();
    const due = await env.store.dueForExpiry(isoTimestamp(env.clock.now()), limit);
    let n = 0;
    for (const a of due) {
      const after = await this.load(env, a.id);
      if (after && after.status !== "pending") n++;
    }
    // H7: pending approvals delivered to channels with status pull get their missed answers.
    if ([...this.channelMap.values()].some((c) => c.status) || this.consoleFromEnv()?.status) {
      const page = await env.store.list({ status: "pending", limit });
      for (const a of page.items) {
        try {
          const after = await this.pullStatus(env, a);
          if (after && after.status !== "pending") n++;
        } catch (e) {
          this.log("warn", "status pull during sweep failed", { error: errorType(e), approval_id: a.id });
        }
      }
    }
    // D1: executions never settled within the reservation TTL are released and recorded as unsettled.
    // N9: overdue means unsettled past the reservation TTL AND with an expired lease, so an effect whose holder keeps
    // renewing is never recorded unsettled while it runs.
    const stale = await env.store.dueExecutions(isoTimestamp(env.clock.now() - this.reservationTtlMs), limit, {
      now: env.clock.now(),
    });
    for (const e of stale) {
      const r = await this.settleAs(
        e.key,
        { ok: false, errorType: "hitl.unsettled", tenant: e.action.tenant ?? null },
        true,
      );
      if (r.changed) n++;
    }
    return n;
  }

  /** The request a channel renders for one approver of an approval (for custom channels and re-delivery). */
  request(approval: Approval, approver: string): ReturnType<typeof approvalRequest> {
    const policy = this.policyValue ?? this.lastResolved.get(approval.tenant);
    return approvalRequest(approval, approver, policy?.approvers.get(approver));
  }

  // ---------------------------------------------------------------- tools

  /**
   * ToolMiddleware: `(Tool) => Tool` that authorizes, then executes with the frozen (or edited) args, and settles
   * limits and receipts. Throws `ActionDenied` or `ApprovalPending` when not granted. Already gated tools are
   * returned as is (never gated twice).
   */
  readonly wrap = <A, R>(tool: Tool<A, R>, defaults: GatedToolOptions = {}): Tool<A, R> => {
    const mark = gatedBy(tool);
    if (mark?.gate === this) return tool;
    const inner = (mark?.tool ?? tool) as Tool<A, R>;
    const schema = inner.input_schema;
    const parser = coreParser(tool) ?? coreParser(inner);
    const mw = toolMiddleware(async (call, next) => {
      const per = (call.context.attributes?.hitl ?? {}) as ToolCallOptions;
      const resource = per.resource ?? (defaults.resource ? safeCall(defaults.resource, call.args) : undefined);
      const action: Action = {
        tool: inner.name,
        args: call.args,
        ...(call.context.callId !== undefined ? { call_id: call.context.callId } : {}),
        ...(per.actor !== undefined ? { actor: per.actor } : {}),
        ...(per.tenant !== undefined ? { tenant: per.tenant } : {}),
        ...(resource !== undefined ? { resource } : {}),
        ...(defaults.context || per.context
          ? { context: { ...(defaults.context ?? {}), ...(per.context ?? {}) } }
          : {}),
      };
      // Per-call attributes never pick the execution identity: consume, executionKey and key are host options only.
      const {
        actor: _a,
        tenant: _t,
        context: _c,
        resource: _r,
        consume: _consume,
        executionKey: _executionKey,
        key: _key,
        ...authOptions
      } = per;
      const auth = await this.authorize(action, {
        ...authOptions,
        ...(call.context.signal && !authOptions.signal ? { signal: call.context.signal } : {}),
        ...(schema && Object.keys(schema).length > 0 ? { inputSchema: schema } : {}),
        // Middlewares run inside the tool's recording span, so the open span is the `tool_call` event.
        ...(currentSpanId() !== undefined ? { toolCallId: currentSpanId() as string } : {}),
      });
      auth.raiseForStatus();
      // H6-3: core passes args JCS-equal to the call's validated args straight through and validates other args once;
      // edited args must survive that validation unchanged, so what runs is what the approver approved.
      const granted = auth.args;
      let runWith: unknown = granted;
      if (jcs(granted as never) !== jcs(call.args as never)) {
        try {
          runWith = await stableArgs(parser, granted, inner.name);
        } catch (e) {
          await auth.failed(e);
          throw e;
        }
      }
      let result: unknown;
      const stop = auth.keepAlive();
      try {
        result = await next(runWith, call.context);
      } catch (e) {
        stop();
        await auth.failed(e);
        throw e;
      }
      stop();
      await auth.succeeded();
      return result;
    });
    const wrapped = wrapTool(inner, mw) as Tool<A, R>;
    Object.defineProperty(wrapped, GATED, { value: { gate: this, tool: inner }, enumerable: false });
    return wrapped;
  };

  /** Define a gated core Tool that is also a plain async function: `await issueRefund({ order_id, amount })`. */
  tool<const S extends JsonSchemaObject | StandardJsonSchema, R>(
    options: DefineToolOptions<S, R> & GatedToolOptions,
  ): GatedTool<ToolArgs<S>, Awaited<R>> {
    const { resource, context, ...def } = options;
    const base = defineTool(def as DefineToolOptions<S, R>);
    const gated = this.wrap(base, { ...(resource ? { resource } : {}), ...(context ? { context } : {}) });
    const fn = ((args: ToolArgs<S>, ctx?: ToolContext) => gated.execute(args as never, ctx)) as GatedTool<
      ToolArgs<S>,
      Awaited<R>
    >;
    for (const [k, v] of Object.entries(gated))
      if (k !== "name" && k !== "length") (fn as unknown as Record<string, unknown>)[k] = v;
    Object.defineProperty(fn, "name", { value: gated.name, enumerable: true });
    Object.defineProperty(fn, "tool", { value: gated, enumerable: false });
    Object.defineProperty(fn, GATED, { value: gatedBy(gated), enumerable: false });
    return fn;
  }

  /**
   * One inbound handler for every channel with a receiver: a Fetch `(Request) => Promise<Response>`. Routes by the
   * channel name in the path (`/hitl/slack`). Reads the raw body before anything parses it.
   */
  webhooks(options: WebhookOptions = {}): (request: Request) => Promise<Response> {
    const implicit = this.consoleFromEnv();
    return webhookHandler(
      {
        channels: implicit ? new Map([[implicit.name, implicit]]) : this.channelMap,
        now: () => this.env().clock.now(),
        respond: (id, review, opts) => this.respondIn(this.env(), id, review, opts),
        get: (id) => this.get(id),
        log: (level, message, fields) => this.log(level, message, fields),
        reportError: (e) => this.reportError(e),
      },
      options,
    );
  }
}
