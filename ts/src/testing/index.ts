/**
 * `@viewportai/hitl/testing`: fakes that keep the real policy engine and lifecycle and replace only the humans, the
 * store and the clock (DESIGN 11). A test that passes means the policy really decides that way.
 *
 * ```ts
 * using approvals = fakeApprovals({ answer: "deny" });
 * await expect(issueRefund({ order_id: "A-1002", amount: 900 })).rejects.toThrow(ActionDenied);
 * expect(approvals).toHaveAsked("issue_refund", { args: { amount: { gt: 50 } } });
 * ```
 */

import { type Matcher, type MatchResult, match, parseDuration } from "@viewportai/core";
import { FakeClock } from "@viewportai/core/testing";
import type { ApproverContext, Deferred } from "../approvers/index.js";
import type { ApprovalRequest } from "../channel/types.js";
import { signSlack, standardWebhookHeaders, statusRequestPayload } from "../crypto/index.js";
import { Gate, type GateOptions } from "../gate.js";
import type { Decision, Facts } from "../policy/evaluate.js";
import { Policy, type PolicyInput } from "../policy/policy.js";
import { enterFake, FAKE_SCOPE, type FakeRecord, type FakeScope, runInFake } from "../scope.js";
import { MemoryStore } from "../store/memory.js";
import type { Action, Effect, ReviewInput } from "../types.js";

export { FakeClock, SequentialIds } from "@viewportai/core/testing";
export type { FakeRecord } from "../scope.js";
export { type StoreContractOptions, sampleApproval, storeContract } from "./store-contract.js";

/** One scripted answer: a word, a review, or a function of the request. */
export type ScriptedAnswer =
  | "approve"
  | "deny"
  | "timeout"
  | ReviewInput
  | ((
      request: ApprovalRequest,
    ) => "approve" | "deny" | "timeout" | ReviewInput | Promise<"approve" | "deny" | "timeout" | ReviewInput>);

/** A single answer, a sequence consumed in order, or answers by tool name. */
export type AnswerScript =
  | ScriptedAnswer
  | readonly ScriptedAnswer[]
  | Readonly<Record<string, ScriptedAnswer | readonly ScriptedAnswer[]>>;

export interface FakeApprovalsOptions {
  /** Default `"approve"`. */
  answer?: AnswerScript;
  /** Fail (on dispose, or `approvals.check()`) for any ask the script did not expect. */
  strict?: boolean;
  /** Start time for the FakeClock. */
  now?: number | string | Date;
}

const isScriptMap = (a: AnswerScript): a is Readonly<Record<string, ScriptedAnswer | readonly ScriptedAnswer[]>> =>
  typeof a === "object" && a !== null && !Array.isArray(a) && !("answer" in a);

/** Records gated actions inside a fake scope and answers asks from a script. Disposable. */
export class FakeApprovals implements FakeScope, Disposable {
  readonly clock: FakeClock;
  readonly store = new MemoryStore();
  /** Every request an approver was asked to answer. */
  readonly requests: ApprovalRequest[] = [];
  /** Every gated action's outcome, in order. */
  readonly decisions: FakeRecord[] = [];
  /** Asks the script did not expect (strict mode). */
  readonly unexpected: string[] = [];
  private script: AnswerScript;
  private readonly queues = new Map<string, ScriptedAnswer[]>();
  private restore: (() => void) | undefined;

  constructor(private readonly options: FakeApprovalsOptions = {}) {
    this.clock = new FakeClock(options.now);
    this.script = options.answer ?? "approve";
  }

  /** Replace the script: `approvals.answer("deny")`, a list, a map by tool, or a function. */
  answer(script: AnswerScript): this;
  /** @internal FakeScope: answer one requirement. */
  answer(request: ApprovalRequest, ctx: ApproverContext): Promise<ReviewInput | Deferred>;
  answer(a: AnswerScript | ApprovalRequest, ctx?: ApproverContext): this | Promise<ReviewInput | Deferred> {
    if (ctx === undefined) {
      this.script = a as AnswerScript;
      this.queues.clear();
      return this;
    }
    return this.respond(a as ApprovalRequest, ctx);
  }

  private next(tool: string): ScriptedAnswer | undefined {
    const s = this.script;
    let entry: ScriptedAnswer | readonly ScriptedAnswer[] | undefined;
    if (Array.isArray(s)) entry = s;
    else if (typeof s !== "function" && isScriptMap(s as AnswerScript))
      entry = (s as Record<string, ScriptedAnswer | readonly ScriptedAnswer[]>)[tool];
    else return s as ScriptedAnswer;
    if (entry === undefined) return undefined;
    if (!Array.isArray(entry)) return entry as ScriptedAnswer;
    const key = Array.isArray(s) ? "*" : tool;
    if (!this.queues.has(key)) this.queues.set(key, [...(entry as ScriptedAnswer[])]);
    return this.queues.get(key)?.shift();
  }

  private async respond(request: ApprovalRequest, ctx: ApproverContext): Promise<ReviewInput | Deferred> {
    this.requests.push(request);
    let a = this.next(request.tool);
    if (a === undefined) {
      if (this.options.strict) this.unexpected.push(`unexpected ask for ${request.tool} (${request.approval_id})`);
      a = this.options.strict ? "deny" : "approve";
    }
    const resolved = typeof a === "function" ? await a(request) : a;
    if (resolved === "timeout") {
      this.clock.set(Date.parse(ctx.approval.expires_at) + 1);
      return { deferred: true, deliveries: [] };
    }
    const review: ReviewInput = typeof resolved === "string" ? { answer: resolved } : resolved;
    return { by: "fake:approvals", ...review, digest: review.digest ?? request.digest };
  }

  /** @internal FakeScope. */
  record(r: FakeRecord): void {
    this.decisions.push(r);
  }

  /** The most recent gated action. */
  get last(): FakeRecord | undefined {
    return this.decisions[this.decisions.length - 1];
  }

  /** Records that needed an approval. */
  get items(): FakeRecord[] {
    return this.decisions.filter((d) => d.asked);
  }

  private find(
    filter: (r: FakeRecord) => boolean,
    tool: string | undefined,
    spec: { args?: Matcher; rules?: Matcher } = {},
  ): MatchResult {
    const rows = this.decisions
      .filter(filter)
      .map((r) => ({ tool: r.tool, args: r.args, status: r.status, rules: r.rules }));
    const want: Record<string, Matcher> = {};
    if (tool !== undefined) want.tool = /[*?[]/.test(tool) ? { glob: tool } : tool;
    if (spec.args !== undefined) want.args = spec.args;
    if (spec.rules !== undefined) want.rules = spec.rules;
    return match({ contains: Object.keys(want).length > 0 ? want : { exists: true } }, rows);
  }

  /** Was an approval asked (for this tool, with args matching)? A core MatchResult listing what was recorded. */
  asked(tool?: string, spec?: { args?: Matcher; rules?: Matcher }): MatchResult {
    return this.find((r) => r.asked, tool, spec);
  }

  /** Was it allowed by policy without asking? */
  allowed(tool?: string, spec?: { args?: Matcher; rules?: Matcher }): MatchResult {
    return this.find((r) => r.status === "allowed", tool, spec);
  }

  /** Was it refused (denied, expired or cancelled)? */
  denied(tool?: string, spec?: { args?: Matcher; rules?: Matcher }): MatchResult {
    return this.find((r) => r.status === "denied" || r.status === "expired" || r.status === "cancelled", tool, spec);
  }

  /** Advance the fake clock: `approvals.advance("4h")`. */
  advance(duration: string | number): this {
    this.clock.advance(typeof duration === "number" ? duration : parseDuration(duration));
    return this;
  }

  /** Throws when strict mode saw asks the script did not expect. */
  check(): void {
    if (this.unexpected.length > 0) throw new Error(`fakeApprovals (strict): ${this.unexpected.join("; ")}`);
  }

  /** @internal Enter this scope for the current async context. */
  enter(): this {
    this.restore = enterFake(this);
    return this;
  }

  [Symbol.dispose](): void {
    this.restore?.();
    this.restore = undefined;
    this.check();
  }
}

/**
 * A context-local fake scope: every Gate keeps its own policy but answers through the script, a memory store and a
 * FakeClock. Use with `using approvals = fakeApprovals(...)`, or `await fakeApprovals.run(opts, async (approvals) => ...)`.
 */
export const fakeApprovals: ((options?: FakeApprovalsOptions) => FakeApprovals) & {
  run<T>(options: FakeApprovalsOptions, fn: (approvals: FakeApprovals) => T | Promise<T>): Promise<T>;
} = Object.assign((options: FakeApprovalsOptions = {}) => new FakeApprovals(options).enter(), {
  async run<T>(options: FakeApprovalsOptions, fn: (approvals: FakeApprovals) => T | Promise<T>): Promise<T> {
    const approvals = new FakeApprovals(options);
    const out = await runInFake(approvals, () => fn(approvals));
    approvals.check();
    return out;
  },
});

export interface FakeGateOptions extends Omit<GateOptions, "store" | "clock">, FakeApprovalsOptions {}

/** A gate pinned to its own fake scope, for code that builds gates per test. `gate.approvals` records. */
export function fakeGate(options: FakeGateOptions = {}): Gate & { readonly approvals: FakeApprovals } {
  const { answer, strict, now, ...rest } = options;
  const approvals = new FakeApprovals({
    ...(answer !== undefined ? { answer } : {}),
    ...(strict !== undefined ? { strict } : {}),
    ...(now !== undefined ? { now } : {}),
  });
  const gate = new Gate({
    ...rest,
    store: approvals.store,
    clock: approvals.clock,
    [FAKE_SCOPE]: approvals,
  } as GateOptions);
  return Object.assign(gate, { approvals });
}

/** Policy-only: the pure decision for an action, with optional facts. */
export function decide(policy: PolicyInput, action: Action, facts: Facts = {}): Decision {
  return Policy.from(policy).evaluate(action, facts);
}

// ---------------------------------------------------------------- vitest matchers

interface MatcherContext {
  isNot: boolean;
  utils?: { printReceived(v: unknown): string };
}
type Spec = { args?: Matcher; rules?: Matcher };
const result = (pass: boolean, message: string) => ({ pass, message: () => message });

/** `expect.extend(hitlMatchers)`: toHaveAsked, toHaveAllowed, toHaveDenied, toDecide. */
export const hitlMatchers = {
  toHaveAsked(this: MatcherContext, received: FakeApprovals, tool?: string, spec?: Spec) {
    const r = received.asked(tool, spec);
    return result(
      r.passed,
      r.passed
        ? `expected no ask${tool ? ` for ${tool}` : ""}`
        : `expected an ask${tool ? ` for ${tool}` : ""}:\n${r.message}`,
    );
  },
  toHaveAllowed(this: MatcherContext, received: FakeApprovals, tool?: string, spec?: Spec) {
    const r = received.allowed(tool, spec);
    return result(
      r.passed,
      r.passed
        ? `expected ${tool ?? "nothing"} not to be allowed`
        : `expected ${tool ?? "an action"} to be allowed:\n${r.message}`,
    );
  },
  toHaveDenied(this: MatcherContext, received: FakeApprovals, tool?: string, spec?: Spec) {
    const r = received.denied(tool, spec);
    return result(
      r.passed,
      r.passed
        ? `expected ${tool ?? "nothing"} not to be denied`
        : `expected ${tool ?? "an action"} to be denied:\n${r.message}`,
    );
  },
  toDecide(
    this: MatcherContext,
    received: PolicyInput,
    action: Action,
    expected: Effect | { effect: Effect; rules?: string[] },
    facts?: Facts,
  ) {
    const d = decide(received, action, facts);
    const want = typeof expected === "string" ? { effect: expected } : expected;
    const pass =
      d.effect === want.effect &&
      (want.rules === undefined || [...want.rules].sort().join() === [...d.rules].sort().join());
    return result(pass, `expected ${action.tool} to be ${JSON.stringify(want)}, got:\n${d.explain()}`);
  },
};

export interface HitlMatchers<R = unknown> {
  toHaveAsked(tool?: string, spec?: Spec): R;
  toHaveAllowed(tool?: string, spec?: Spec): R;
  toHaveDenied(tool?: string, spec?: Spec): R;
  toDecide(action: Action, expected: Effect | { effect: Effect; rules?: string[] }, facts?: Facts): R;
}

// ---------------------------------------------------------------- channel request builders

export interface SlackRequestOptions {
  signingSecret: string;
  approvalId: string;
  digest: string;
  answer?: "approve" | "deny";
  userId?: string;
  /** Epoch ms. Default `Date.now()`. */
  now?: number;
  url?: string;
  actionTs?: string;
  responseUrl?: string;
}

/** A correctly signed Slack `block_actions` request for testing a mounted `gate.webhooks()`. */
export async function slackRequest(o: SlackRequestOptions): Promise<Request> {
  const answer = o.answer ?? "approve";
  const payload = {
    type: "block_actions",
    user: { id: o.userId ?? "U0TEST" },
    ...(o.responseUrl ? { response_url: o.responseUrl } : {}),
    actions: [
      {
        action_id: answer === "approve" ? "viewport_hitl_approve" : "viewport_hitl_deny",
        value: JSON.stringify({ a: o.approvalId, d: o.digest, x: answer }),
        action_ts: o.actionTs ?? String((o.now ?? Date.now()) / 1000),
      },
    ],
  };
  const body = new URLSearchParams({ payload: JSON.stringify(payload) }).toString();
  const ts = Math.floor((o.now ?? Date.now()) / 1000);
  return new Request(o.url ?? "https://example.test/hitl/slack", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "x-slack-request-timestamp": String(ts),
      "x-slack-signature": await signSlack(o.signingSecret, ts, body),
    },
    body,
  });
}

export interface WebhookRequestOptions {
  secret: string;
  body: unknown;
  id?: string;
  now?: number;
  url?: string;
}

/** A Standard Webhooks signed request (review replies to `gate.webhooks()`). */
export async function webhookRequest(o: WebhookRequestOptions): Promise<Request> {
  const body = typeof o.body === "string" ? o.body : JSON.stringify(o.body);
  const id = o.id ?? `msg_${Math.random().toString(36).slice(2)}`;
  const headers = await standardWebhookHeaders(o.secret, id, Math.floor((o.now ?? Date.now()) / 1000), body);
  return new Request(o.url ?? "https://example.test/hitl/webhook", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body,
  });
}

export interface StatusRequestOptions {
  /** The channel's inbound secret (what review callbacks are signed with). */
  secret: string;
  approvalId: string;
  id?: string;
  now?: number;
  /** The channel's base URL; `/approvals/<id>` is appended. Default `https://example.test/hitl/webhook`. */
  url?: string;
}

/** A signed status read, `GET <url>/approvals/<id>` (Console H7), for `gate.webhooks()` with a `webhook` channel. */
export async function statusRequest(o: StatusRequestOptions): Promise<Request> {
  const id = o.id ?? `msg_${Math.random().toString(36).slice(2)}`;
  const headers = await standardWebhookHeaders(
    o.secret,
    id,
    Math.floor((o.now ?? Date.now()) / 1000),
    statusRequestPayload(o.approvalId),
  );
  return new Request(`${o.url ?? "https://example.test/hitl/webhook"}/approvals/${encodeURIComponent(o.approvalId)}`, {
    method: "GET",
    headers,
  });
}
