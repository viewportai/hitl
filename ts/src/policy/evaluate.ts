import { jcs, type MatchResult, queryPath } from "@viewportai/core";
import { checkInvariants, type InvariantFacts } from "../invariants/evaluate.js";
import { type Action, type Effect, type Grant, type Requirement, requirementRules } from "../types.js";
import { failureLine, type Masked, touchesMasked } from "./masked.js";
import { effectRank, type MergedPolicy, type Rule } from "./normalize.js";

/** What the gate loads from the store before evaluating. Pure evaluation takes it as an argument. */
export interface Facts {
  /** Committed plus reserved usage in the current window, by rule id, for rules with a `limit`. */
  usage?: Readonly<Record<string, number>>;
  /** Live grants already filtered to the action's scope and tenant. */
  grants?: readonly Grant[];
  /** The action digest, so `exact` grants can be checked. */
  actionDigest?: string;
  /**
   * Facts for `invariants:`. Without them, `after` and `limit` invariants that apply fail closed. `ownOutcomes`
   * (default true): a policy allow counts as this call's `allowed` approval outcome for approval selectors.
   */
  invariants?: InvariantFacts & { ownOutcomes?: boolean };
}

export type RuleStatus = "match" | "no_match" | "unknown";

export interface RuleTrace {
  rule: string;
  effect: Effect;
  status: RuleStatus;
  applied: boolean;
  /** Why, in one line: which part did not match, or what could not be decided. */
  why: string;
}

export interface DecisionData {
  effect: Effect;
  rules: string[];
  reason: string;
  risk: number;
  requirements: Requirement[];
  policy_digest: string;
  /** Applied ask rules that carry a limit: grants never bypass them. */
  limited: string[];
  edits: boolean;
  /** Every applied ask rule says `edits: redacted`: edits stay allowed over redacted args. */
  edits_redacted?: boolean;
  timeout_ms: number | null;
  on_timeout: "deny" | "allow";
}

/** The pure output of policy evaluation. A value, never an exception. */
export class Decision implements DecisionData {
  readonly effect: Effect;
  readonly rules: string[];
  readonly reason: string;
  readonly risk: number;
  readonly requirements: Requirement[];
  readonly policy_digest: string;
  readonly limited: string[];
  readonly edits: boolean;
  readonly edits_redacted: boolean;
  readonly timeout_ms: number | null;
  readonly on_timeout: "deny" | "allow";
  readonly trace: readonly RuleTrace[];

  constructor(data: DecisionData, trace: readonly RuleTrace[]) {
    this.effect = data.effect;
    this.rules = data.rules;
    this.reason = data.reason;
    this.risk = data.risk;
    this.requirements = data.requirements;
    this.policy_digest = data.policy_digest;
    this.limited = data.limited;
    this.edits = data.edits;
    this.edits_redacted = data.edits && data.edits_redacted === true;
    this.timeout_ms = data.timeout_ms;
    this.on_timeout = data.on_timeout;
    this.trace = trace;
    Object.freeze(this);
  }

  get allowed(): boolean {
    return this.effect === "allow";
  }
  get denied(): boolean {
    return this.effect === "deny";
  }
  get needsApproval(): boolean {
    return this.effect === "ask";
  }

  /** Multi-line trace: the outcome, then each rule with matched / not matched / unknown and why. */
  explain(): string {
    const head = `${this.effect.toUpperCase()}${this.rules.length > 0 ? ` by ${this.rules.join(", ")}` : ""}: ${this.reason}`;
    const lines = this.trace.map(
      (t) =>
        `  ${t.applied ? "*" : " "} ${t.rule} (${t.effect}): ${t.status.replace("_", " ")}${t.why ? `. ${t.why}` : ""}`,
    );
    const req =
      this.requirements.length > 0
        ? [
            `  needs: ${this.requirements.map((r) => `${r.approver} x${r.quorum} (${requirementRules(r).join(", ")})`).join(", ")}`,
          ]
        : [];
    return [head, ...lines, ...req].join("\n");
  }

  toJSON(): DecisionData & { trace: readonly RuleTrace[] } {
    return {
      effect: this.effect,
      rules: this.rules,
      reason: this.reason,
      risk: this.risk,
      requirements: this.requirements,
      policy_digest: this.policy_digest,
      limited: this.limited,
      edits: this.edits,
      ...(this.edits_redacted ? { edits_redacted: true } : {}),
      timeout_ms: this.timeout_ms,
      on_timeout: this.on_timeout,
      trace: this.trace,
    };
  }
}

/** The document `when` and `unless` match against. Absent fields stay absent (missing is not null). */
export function matchTarget(action: Action): Record<string, unknown> {
  const doc: Record<string, unknown> = {};
  if (action.args !== undefined) doc.args = action.args;
  if (action.actor !== undefined) doc.actor = action.actor;
  if (action.resource !== undefined) doc.resource = action.resource;
  if (action.tenant !== undefined) doc.tenant = action.tenant;
  if (action.context !== undefined) doc.context = action.context;
  doc.risk = action.risk ?? 0;
  return doc;
}

/** The document JSONPath in `limit.sum`, `limit.by` and `to:` resolves against: the whole action. */
export function pathTarget(action: Action): Record<string, unknown> {
  return {
    tool: action.tool,
    ...matchTarget(action),
    ...(action.call_id !== undefined ? { call_id: action.call_id } : {}),
  };
}

const firstLine = (r: MatchResult, masked?: Masked): string =>
  r.failures[0] ? failureLine(r.failures[0], masked) : "";
const unknownLine = (r: MatchResult, masked?: Masked): string => {
  const f = r.failures.find((x) => x.status === "unknown");
  return f ? failureLine(f, masked) : firstLine(r, masked);
};

/** Common field names that are also other languages' operators: used by mistake, a did-you-mean in the reason. */
const RUNTIME_HINTS: Readonly<Record<string, string>> = {
  in: "any_of (of equals)",
  enum: "any_of (of equals)",
  max: "lte",
  maximum: "lte",
  min: "gte",
  minimum: "gte",
};

/**
 * A did-you-mean for an indeterminate field pattern: `{ in: [...] }` applied to a string compares it to an object and
 * can never decide. Best effort, for field paths written directly in the condition.
 */
function operatorHint(spec: unknown, r: MatchResult): string {
  const f = r.failures.find((x) => x.status === "unknown");
  if (!f || !/expected an object/.test(f.message)) return "";
  let node: unknown = spec;
  for (const seg of f.path.split(/[.[\]]/).filter(Boolean)) {
    if (node === null || typeof node !== "object" || Array.isArray(node)) return "";
    node = (node as Record<string, unknown>)[seg];
  }
  if (node === null || typeof node !== "object" || Array.isArray(node)) return "";
  for (const k of Object.keys(node)) {
    const op = RUNTIME_HINTS[k.toLowerCase()];
    if (op) return `; the field pattern { ${k}: ... } was applied to a non-object, did you mean ${op}?`;
  }
  return "";
}

/** Does a `limit.sum` JSONPath (`$.args.amount`) point at a masked value? Then the amount is not printed. */
const sumMasked = (sum: string, masked: Masked | undefined): boolean =>
  masked !== undefined && touchesMasked(masked, sum.replace(/^\$\.?/, ""));

/** The amount this action adds to a limit: the `sum` value, or 1 for counts. `undefined` means undecidable. */
export function limitAmount(rule: Rule, action: Action): number | undefined {
  if (!rule.limit) return undefined;
  if (rule.limit.sum === undefined) return 1;
  const nodes = queryPath(pathTarget(action), rule.limit.sum);
  const v = nodes.length === 1 ? nodes[0] : undefined;
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : undefined;
}

/** The partition key value for `limit.by`, as a string. Missing values partition together under `-`. */
export function limitPartition(rule: Rule, action: Action): string {
  if (!rule.limit?.by) return "*";
  const nodes = queryPath(pathTarget(action), rule.limit.by);
  if (nodes.length !== 1) return "-";
  const v = nodes[0];
  // Non-strings serialize with JCS, so key order never splits one partition into two (same in both languages).
  try {
    return typeof v === "string" ? v : jcs(v);
  } catch {
    return "-";
  }
}

/** Does the rule's tool pattern and `when` match, ignoring `unless` and `limit`? Used for limit accounting. */
export function ruleScopeMatches(rule: Rule, action: Action): boolean {
  if (rule.tenant !== undefined && action.tenant !== rule.tenant) return false;
  if (rule.toolMatcher.match(action.tool).status === "fail") return false;
  if (!rule.when) return true;
  return rule.when.match(matchTarget(action)).status !== "fail";
}

function evaluateRule(
  rule: Rule,
  action: Action,
  target: Record<string, unknown>,
  facts: Facts,
  masked?: Masked,
): RuleTrace {
  const t = (status: RuleStatus, why: string): RuleTrace => ({
    rule: rule.id,
    effect: rule.effect,
    status,
    applied: rule.effect === "allow" ? status === "match" : status !== "no_match",
    why,
  });
  if (rule.tenant !== undefined && action.tenant !== rule.tenant)
    return t("no_match", `only for tenant ${rule.tenant}`);
  // Unknown never produces an allow: an undecidable tool pattern makes the rule indeterminate (an allow rule does not
  // apply, a deny or ask rule does), like `when`.
  const tool = rule.toolMatcher.match(action.tool);
  if (tool.status === "fail") return t("no_match", `tool "${action.tool}" is not ${rule.tools.join(" or ")}`);
  let status: RuleStatus = tool.status === "unknown" ? "unknown" : "match";
  let why = tool.status === "unknown" ? `indeterminate: tool "${action.tool}" against ${rule.tools.join(" or ")}` : "";
  if (rule.when) {
    const r = rule.when.match(target);
    if (r.status === "fail") return t("no_match", firstLine(r, masked));
    if (r.status === "unknown") {
      status = "unknown";
      why = `indeterminate: ${unknownLine(r, masked)}${operatorHint(rule.when.spec, r)}`;
    }
  }
  if (rule.unless) {
    const r = rule.unless.match(target);
    // unless: pass means the exception applies. Unknown fails closed by effect: the rule is indeterminate, so an
    // allow rule does not apply (an undecidable exception never keeps an allow) and a deny or ask rule does.
    if (r.status === "pass") return t("no_match", "unless matched");
    if (r.status === "unknown") {
      status = "unknown";
      why = `indeterminate unless: ${unknownLine(r, masked)}${operatorHint(rule.unless.spec, r)}`;
    }
  }
  if (rule.limit) {
    const amount = limitAmount(rule, action);
    const usage = facts.usage?.[rule.id];
    if (amount === undefined) {
      status = "unknown";
      why = `indeterminate: ${rule.limit.sum} is not a non-negative number`;
    } else if (usage === undefined) {
      status = "unknown";
      why = "indeterminate: limit usage unavailable";
    } else if (usage + amount <= rule.limit.max) {
      return t(
        "no_match",
        sumMasked(rule.limit.sum ?? "", masked)
          ? `within limit (amount masked) per ${rule.limit.per}`
          : `within limit: ${usage} + ${amount} <= ${rule.limit.max} per ${rule.limit.per}`,
      );
    } else if (status === "match") {
      why = sumMasked(rule.limit.sum ?? "", masked)
        ? `over limit (amount masked): at most ${rule.limit.max} per ${rule.limit.per}`
        : `over limit: ${usage} + ${amount} > ${rule.limit.max} per ${rule.limit.per}`;
    }
  }
  return t(status, why);
}

export interface EvaluateOptions {
  /** Timeouts and quorum defaults from approver specs and the gate. */
  defaultTimeoutMs?: number;
  /**
   * Paths masked in this action: their values never appear in reasons or traces. Omitted, `Policy.evaluate`
   * derives them from the policy's `secrets:`, `inputSchema` and the default rules; `null` masks nothing
   * (`redact: false`).
   */
  masked?: Masked | null;
  /** The tool's input schema, for declared secrets when `masked` is omitted (`explain --schema`). */
  inputSchema?: Record<string, unknown>;
}

/**
 * Pure policy evaluation. Every rule is evaluated; the most restrictive applied effect wins (deny > ask > allow);
 * no applied rule means the policy default. Ask rules combine: every applied ask rule's requirements are needed.
 */
export function evaluatePolicy(
  policy: MergedPolicy,
  action: Action,
  facts: Facts = {},
  options: EvaluateOptions = {},
): Decision {
  const target = matchTarget(action);
  const trace = policy.rules.map((r) => evaluateRule(r, action, target, facts, options.masked ?? undefined));
  const applied = trace.filter((t) => t.applied);
  const risk = action.risk ?? 0;
  let effect: Effect = policy.default;
  let winners: RuleTrace[] = [];
  if (applied.length > 0) {
    effect = applied.reduce<Effect>((e, t) => (effectRank(t.effect) > effectRank(e) ? t.effect : e), "allow");
    winners = applied.filter((t) => t.effect === effect);
  }
  const ruleById = new Map(policy.rules.map((r) => [r.id, r]));
  const winnerRules = winners.map((w) => ruleById.get(w.rule) as Rule);
  const reasonFrom = (): string => {
    if (winners.length === 0) return `No rule matched; the default is ${policy.default}`;
    const withReason = winnerRules.find((r) => r.reason);
    const unknown = winners.find((w) => w.status === "unknown");
    if (withReason?.reason && !unknown) return withReason.reason;
    if (unknown)
      return withReason?.reason ? `${withReason.reason} (${unknown.why})` : `Rule ${unknown.rule}: ${unknown.why}`;
    return `Rule ${winners[0]?.rule} says ${effect}`;
  };

  let requirements: Requirement[] = [];
  let limited: string[] = [];
  let edits = false;
  let editsRedacted = false;
  let timeoutMs: number | null = null;
  let onTimeout: "deny" | "allow" = "deny";
  if (effect === "ask") {
    const asks = winnerRules.length > 0 ? winnerRules : [];
    limited = asks.filter((r) => r.limit !== undefined).map((r) => r.id);
    const seen = new Set<string>();
    const timeouts: number[] = [];
    const onTimeouts: Array<"deny" | "allow"> = [];
    for (const r of asks) {
      for (const name of r.approvers) {
        const spec = policy.approvers.get(name);
        const key = `${r.id}\u0000${name}`;
        if (seen.has(key)) continue;
        seen.add(key);
        requirements.push({ rule: r.id, approver: name, quorum: r.quorum ?? spec?.quorum ?? 1, satisfied: false });
        const tm = r.timeoutMs ?? spec?.timeoutMs ?? options.defaultTimeoutMs;
        if (tm !== undefined) timeouts.push(tm);
        onTimeouts.push(r.onTimeout ?? spec?.onTimeout ?? "deny");
      }
    }
    if (asks.length === 0) {
      requirements = [{ rule: "default", approver: "default", quorum: 1, satisfied: false }];
      const spec = policy.approvers.get("default");
      const tm = spec?.timeoutMs ?? options.defaultTimeoutMs;
      if (tm !== undefined) timeouts.push(tm);
      onTimeouts.push(spec?.onTimeout ?? "deny");
    }
    requirements = mergeRequirements(requirements);
    edits = asks.length > 0 && asks.every((r) => r.edits);
    editsRedacted = edits && asks.every((r) => r.editsRedacted === true);
    timeoutMs = timeouts.length > 0 ? Math.min(...timeouts) : null;
    onTimeout = onTimeouts.length > 0 && onTimeouts.every((o) => o === "allow") ? "allow" : "deny";

    // Grants turn ask into allow, never deny into anything, never bypass a limit, and only cover the requirements
    // the remembered approval itself satisfied: every {rule, approver} of this decision must be in the grant.
    const grantable = asks.every((r) => r.grants !== false);
    if (limited.length === 0 && grantable && facts.grants) {
      const grant = facts.grants.find(
        (g) =>
          g.revoked_at === null &&
          g.tool === action.tool &&
          (g.match === "tool" || (facts.actionDigest !== undefined && g.action_digest === facts.actionDigest)) &&
          Array.isArray(g.requirements) &&
          // Only quorum-1 requirements are grantable; a pair granted at quorum 1 no longer applies once the
          // policy raises that requirement's quorum.
          requirements.every(
            (q) =>
              q.quorum === 1 &&
              requirementRules(q).every((rule) =>
                (g.requirements ?? []).some((h) => h.rule === rule && h.approver === q.approver && h.quorum === 1),
              ),
          ),
      );
      if (grant) {
        return new Decision(
          {
            effect: "allow",
            rules: [`grant:${grant.id}`],
            reason: `Allowed by a remembered approval (${grant.approval_id})`,
            risk,
            requirements: [],
            policy_digest: policy.digest,
            limited: [],
            edits: false,
            timeout_ms: null,
            on_timeout: "deny",
          },
          trace,
        );
      }
    }
  }
  return new Decision(
    {
      effect,
      rules: winners.map((w) => w.rule),
      reason: reasonFrom(),
      risk,
      requirements,
      policy_digest: policy.digest,
      limited,
      edits,
      ...(editsRedacted ? { edits_redacted: true } : {}),
      timeout_ms: timeoutMs,
      on_timeout: onTimeout,
    },
    trace,
  );
}

/**
 * One requirement per approver: rules that route to the same approver merge (max quorum, every rule listed), in
 * first-appearance order. A single review then counts toward exactly one requirement.
 */
export function mergeRequirements(list: readonly Requirement[]): Requirement[] {
  const out: Requirement[] = [];
  for (const r of list) {
    const same = out.find((o) => o.approver === r.approver);
    if (!same) {
      out.push({ ...r, rules: [...requirementRules(r)] });
      continue;
    }
    same.quorum = Math.max(same.quorum, r.quorum);
    for (const id of requirementRules(r)) if (!(same.rules as string[]).includes(id)) (same.rules as string[]).push(id);
  }
  return out.map((r) => ((r.rules as string[]).length === 1 ? (({ rules: _r, ...rest }) => rest)(r) : r));
}

/** A deny decision for refusals that happen outside the rules (store down, invalid args, no approver). */
export function refusal(policyDigest: string, reason: string, risk = 0, rules: string[] = []): Decision {
  return new Decision(
    {
      effect: "deny",
      rules,
      reason,
      risk,
      requirements: [],
      policy_digest: policyDigest,
      limited: [],
      edits: false,
      timeout_ms: null,
      on_timeout: "deny",
    },
    [],
  );
}

/**
 * Apply invariants to a rule decision. A deny violation denies (`rules: ["invariant:<name>"]`); an ask violation
 * asks the `default` approver (a human may approve). Grants never bypass invariants. Every invariant appears in the
 * explain trace.
 */
export function applyInvariants(
  policy: MergedPolicy,
  action: Action,
  decision: Decision,
  facts: Facts,
  options: EvaluateOptions = {},
): Decision {
  if (policy.invariants.length === 0) return decision;
  const f = facts.invariants ?? {};
  const self = f.self ?? ((f.ownOutcomes ?? true) && decision.effect === "allow" ? "allowed" : undefined);
  const results = checkInvariants(policy.invariants, action, { ...f, ...(self ? { self } : {}) });
  const trace: RuleTrace[] = [
    ...decision.trace,
    ...results.map((r) => ({
      rule: `invariant:${r.name}`,
      effect: r.effect,
      status: (r.status === "violated" ? "match" : "no_match") as RuleStatus,
      applied: r.status === "violated",
      why: r.status === "violated" ? `violated: ${r.why}` : r.why,
    })),
  ];
  const violated = results.filter((r) => r.status === "violated");
  const denies = violated.filter((r) => r.effect === "deny");
  const asks = violated.filter((r) => r.effect === "ask");
  const ids = (rs: typeof violated) => rs.map((r) => `invariant:${r.name}`);
  const reason = (r: (typeof violated)[number]) => `Invariant "${r.name}" would be violated: ${r.why}`;
  const base = decision.toJSON();
  if (denies.length > 0) {
    const first = denies[0] as (typeof violated)[number];
    return new Decision(
      decision.effect === "deny"
        ? { ...base, rules: [...base.rules, ...ids(denies)] }
        : {
            ...base,
            effect: "deny",
            rules: ids(denies),
            reason: reason(first),
            requirements: [],
            edits: false,
            timeout_ms: null,
            on_timeout: "deny",
            limited: [],
          },
      trace,
    );
  }
  if (asks.length > 0 && decision.effect !== "deny") {
    const first = asks[0] as (typeof violated)[number];
    const requirements = asks.map((r) => ({
      rule: `invariant:${r.name}`,
      approver: "default",
      quorum: 1,
      satisfied: false,
    }));
    const fromAllow = decision.effect === "allow";
    const timeout = policy.approvers.get("default")?.timeoutMs ?? options.defaultTimeoutMs ?? null;
    return new Decision(
      {
        ...base,
        effect: "ask",
        rules: fromAllow ? ids(asks) : [...base.rules, ...ids(asks)],
        reason: fromAllow ? reason(first) : base.reason,
        requirements: mergeRequirements(fromAllow ? requirements : [...base.requirements, ...requirements]),
        edits: fromAllow ? false : base.edits,
        edits_redacted: fromAllow ? false : base.edits_redacted,
        timeout_ms: fromAllow
          ? timeout
          : base.timeout_ms === null
            ? timeout
            : timeout === null
              ? base.timeout_ms
              : Math.min(base.timeout_ms, timeout),
        on_timeout: "deny",
      },
      trace,
    );
  }
  return new Decision(base, trace);
}
