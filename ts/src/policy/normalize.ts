import {
  type CompiledMatcher,
  compileMatcher,
  jcs,
  jcsDigest,
  MATCHER_OPERATORS,
  type Matcher,
  type MatcherOperator,
  parseDuration,
  parsePath,
  SpecError,
  type SpecIssue,
} from "@viewportai/core";
import { PolicyError } from "../errors.js";
import { type CompiledInvariant, parseInvariants } from "../invariants/schema.js";
import { checkSecretPath } from "../redact-declared.js";
import type { Effect } from "../types.js";
import { isPlainObject } from "../util.js";

/** Every core operator except `judge`: policy evaluation is deterministic and offline. */
export const POLICY_OPERATORS: readonly MatcherOperator[] = MATCHER_OPERATORS.filter((o) => o !== "judge");

/**
 * HITL never reads a string as JSON (owner decision, core 38cd12d): a string arg is a string, so a model cannot pass
 * `"{\"amount\": 5}"` to satisfy an object condition. Fixed for every policy, so the policy digest (over the authored
 * documents) does not need to carry it: changing it is a HITL release, not a policy edit.
 */
export const POLICY_MATCHER_OPTIONS = { operators: POLICY_OPERATORS, parseJsonStrings: false } as const;

const EFFECTS: readonly Effect[] = ["allow", "ask", "deny"];
const RANK: Readonly<Record<Effect, number>> = { allow: 0, ask: 1, deny: 2 };
export const mostRestrictive = (a: Effect, b: Effect): Effect => (RANK[a] >= RANK[b] ? a : b);
export const effectRank = (e: Effect): number => RANK[e];

const TOP_KEYS = [
  "$schema",
  "version",
  "default",
  "approvers",
  "risk",
  "rules",
  "invariants",
  "secrets",
  "tests",
] as const;
const RULE_KEYS = [
  "allow",
  "ask",
  "deny",
  "when",
  "unless",
  "limit",
  "reason",
  "approver",
  "quorum",
  "timeout",
  "on_timeout",
  "edits",
  "grants",
] as const;
const ASK_ONLY = ["approver", "quorum", "timeout", "on_timeout", "edits", "grants"] as const;
const APPROVER_KEYS = [
  "channel",
  "to",
  "members",
  "quorum",
  "timeout",
  "on_timeout",
  "self_approval",
  "escalate",
] as const;
const LIMIT_KEYS = ["max", "per", "sum", "by", "unit"] as const;
const TEST_KEYS = ["name", "action", "facts", "expect"] as const;
const NAME = /^[A-Za-z0-9_][A-Za-z0-9_.:*?[\]!-]*$/;

export interface Source {
  file?: string;
  line?: number;
  column?: number;
}

export interface ApproverSpec {
  name: string;
  channel: string;
  to?: string;
  members?: string[];
  /** `members: { permission }`: the host reviewer decides who may answer, given this permission. */
  permission?: string;
  quorum?: number;
  timeoutMs?: number;
  onTimeout?: "deny" | "allow";
  selfApproval?: boolean;
  escalate?: string;
  source?: Source;
}

export interface LimitSpec {
  max: number;
  perMs: number;
  per: string;
  sum?: string;
  by?: string;
  unit?: "usd" | "count" | "units";
}

export interface Rule {
  id: string;
  effect: Effect;
  tools: string[];
  toolMatcher: CompiledMatcher;
  when?: CompiledMatcher;
  unless?: CompiledMatcher;
  limit?: LimitSpec;
  reason?: string;
  approvers: string[];
  quorum?: number;
  timeoutMs?: number;
  onTimeout?: "deny" | "allow";
  edits: boolean;
  /** `edits: redacted`: edits are allowed even when the request's args were redacted. */
  editsRedacted?: boolean;
  /** `grants: false`: approvals for this rule are never remembered and grants never satisfy it. */
  grants?: boolean;
  /** Set on rules from a tenant overlay (`policies/tenants/<tenant>/`): they apply only to that tenant. */
  tenant?: string;
  source?: Source;
  /** The normalized authored form, used for the digest and for `explain`. */
  doc: Record<string, unknown>;
}

export interface PolicyTest {
  name?: string;
  action: Record<string, unknown>;
  facts?: Record<string, unknown>;
  expect: { effect: Effect; rules?: string[]; approvers?: string[] };
  source?: Source;
}

export interface PolicyDocument {
  /** `invariant/v1` documents enforced before each action (tenant overlays may add them too). */
  invariants?: CompiledInvariant[];
  default?: Effect;
  rules: Rule[];
  approvers: ApproverSpec[];
  risk: string[];
  tests: PolicyTest[];
  /** Declared secrets: tool patterns to JSONPaths over the Action document (always masked). */
  secrets?: SecretDeclaration[];
  file?: string;
}

/** One `secrets:` entry: tool patterns (rule pattern sugar) and the JSONPaths they declare secret. */
export interface SecretDeclaration {
  tools: string[];
  toolMatcher: CompiledMatcher;
  paths: string[];
}

export interface NormalizeOptions {
  file?: string;
  /** Load as a tenant overlay: rules apply only to this tenant and may only ask or deny. */
  tenant?: string;
  /** Returns the 1-based position of a path in the source text, when known. */
  locate?: (path: readonly (string | number)[]) => { line: number; column: number } | undefined;
}

class Issues {
  readonly list: SpecIssue[] = [];
  private readonly options: NormalizeOptions;
  constructor(options: NormalizeOptions) {
    this.options = options;
  }
  add(path: readonly (string | number)[], code: string, message: string, suggestion?: string): void {
    const pos = this.options.locate?.(path);
    this.list.push({
      path: formatIssuePath(path),
      code,
      message,
      ...(suggestion !== undefined ? { suggestion } : {}),
      ...(this.options.file !== undefined ? { file: this.options.file } : {}),
      ...(pos ? { line: pos.line, column: pos.column } : {}),
    });
  }
  source(path: readonly (string | number)[]): Source | undefined {
    const pos = this.options.locate?.(path);
    if (!pos && this.options.file === undefined) return undefined;
    return { ...(this.options.file !== undefined ? { file: this.options.file } : {}), ...(pos ?? {}) };
  }
}

export function formatIssuePath(path: readonly (string | number)[]): string {
  let out = "";
  for (const seg of path) {
    if (typeof seg === "number") out += `[${seg}]`;
    else if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(seg)) out += out === "" ? seg : `.${seg}`;
    else out += `[${JSON.stringify(seg)}]`;
  }
  return out;
}

/** Small did-you-mean: the closest candidate within edit distance 2. */
export function suggest(word: string, candidates: readonly string[]): string | undefined {
  let best: string | undefined;
  let bestD = 3;
  for (const c of candidates) {
    const d = editDistance(word, c);
    if (d < bestD) {
      bestD = d;
      best = c;
    }
  }
  return best;
}

function editDistance(a: string, b: string): number {
  const dp = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    let prev = dp[0] as number;
    dp[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = dp[j] as number;
      dp[j] = Math.min((dp[j] as number) + 1, (dp[j - 1] as number) + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return dp[b.length] as number;
}

function checkKeys(
  issues: Issues,
  obj: Record<string, unknown>,
  allowed: readonly string[],
  path: readonly (string | number)[],
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      const s = suggest(key, allowed);
      issues.add([...path, key], "unknown_key", "unknown key", s);
    }
  }
}

const isEffect = (v: unknown): v is Effect => typeof v === "string" && (EFFECTS as readonly string[]).includes(v);

/** A document is shorthand when it is a non-empty mapping whose values are all bare effect strings. */
export function isShorthand(value: unknown): value is Record<string, Effect> {
  if (!isPlainObject(value)) return false;
  const entries = Object.entries(value);
  return entries.length > 0 && entries.every(([k, v]) => isEffect(v) && !(TOP_KEYS as readonly string[]).includes(k));
}

/** Tool patterns become core matchers: a glob when the pattern has glob characters, else equality. */
export function toolPatternMatcher(patterns: readonly string[]): Matcher {
  const one = (p: string): Matcher => (/[*?[]/.test(p) ? { glob: p } : { equals: p });
  return patterns.length === 1 ? one(patterns[0] as string) : { any_of: patterns.map(one) };
}

/**
 * Operator names from other languages that core does not know. Written as a field-pattern key with a scalar or list
 * value (`{ amount: { greater: 5 } }`), the condition would compare `amount` to an object and stay indeterminate for
 * every call: a policy that loads fine and then denies everything. Such a key is a load error with the right
 * operator. A field that is really named like this is matched with `{ fields: { greater: ... } }`, which is never
 * checked. Comparison and equality words only: common field names (in, min, max, maximum, enum, type) are never
 * rejected; used by mistake they stay indeterminate at run time (an allow never applies) with a did-you-mean reason.
 */
const OPERATOR_LOOKALIKES: Readonly<Record<string, string>> = {
  greater: "gt",
  greaterthan: "gt",
  morethan: "gt",
  above: "gt",
  ge: "gte",
  greaterorequal: "gte",
  atleast: "gte",
  less: "lt",
  lesser: "lt",
  lessthan: "lt",
  below: "lt",
  le: "lte",
  lessorequal: "lte",
  atmost: "lte",
  eq: "equals",
  equal: "equals",
  ne: "not",
  neq: "not",
  notequal: "not",
  notequals: "not",
  matches: "regex",
  like: "glob",
  greaterthanorequal: "gte",
  greaterthanorequalto: "gte",
  lessthanorequal: "lte",
  lessthanorequalto: "lte",
  gtr: "gt",
  great: "gt",
  over: "gt",
  under: "lt",
  lessthen: "lt",
  oneof: "any_of",
  equalto: "equals",
  isnot: "not",
  notequalto: "not",
  exceeds: "gt",
  bigger: "gt",
  larger: "gt",
  nin: "not",
  notin: "not",
  regexp: "regex",
  between: "all_of",
  includes: "contains",
};

/** Operators whose operand is itself a matcher (or a list of them); `fields` keys are field names, never checked. */
const MATCHER_OPERANDS = new Set(["any_of", "all_of", "not", "len"]);

function lookalikeOperators(issues: Issues, spec: unknown, path: readonly (string | number)[]): void {
  if (Array.isArray(spec)) {
    spec.forEach((v, i) => {
      lookalikeOperators(issues, v, [...path, i]);
    });
    return;
  }
  if (spec === null || typeof spec !== "object") return;
  const obj = spec as Record<string, unknown>;
  const ops = Object.keys(obj).filter((k) => (MATCHER_OPERATORS as readonly string[]).includes(k));
  if (ops.length > 0) {
    for (const k of ops) {
      if (MATCHER_OPERANDS.has(k)) lookalikeOperators(issues, obj[k], [...path, k]);
      else if (k === "jsonpath" && obj[k] !== null && typeof obj[k] === "object" && !Array.isArray(obj[k]))
        for (const [p, m] of Object.entries(obj[k] as Record<string, unknown>))
          lookalikeOperators(issues, m, [...path, k, p]);
      else if (k === "fields" && obj[k] !== null && typeof obj[k] === "object" && !Array.isArray(obj[k]))
        for (const [f, v] of Object.entries(obj[k] as Record<string, unknown>))
          lookalikeOperators(issues, v, [...path, k, f]);
    }
    return;
  }
  for (const [k, v] of Object.entries(obj)) {
    const op = OPERATOR_LOOKALIKES[k.toLowerCase().replace(/[_\s-]/g, "")];
    const scalar = v === null || ["string", "number", "boolean"].includes(typeof v) || Array.isArray(v);
    if (op !== undefined && scalar) {
      issues.add(
        [...path, k],
        "unknown_operator",
        `"${k}" is not an operator, so this condition could never be decided: write { ${op}: ${JSON.stringify(v)} }, or use fields: { ${k}: ... } if this is a real field`,
        op,
      );
      continue;
    }
    lookalikeOperators(issues, v, [...path, k]);
  }
}

function compileCondition(
  issues: Issues,
  spec: unknown,
  path: readonly (string | number)[],
  file: string | undefined,
): CompiledMatcher | undefined {
  const before = issues.list.length;
  lookalikeOperators(issues, spec, path);
  if (issues.list.length > before) return undefined;
  try {
    return compileMatcher(spec, {
      at: formatIssuePath(path),
      ...POLICY_MATCHER_OPTIONS,
      ...(file !== undefined ? { file } : {}),
    });
  } catch (e) {
    if (e instanceof SpecError) {
      for (const i of e.issues) {
        const pos = issues.source(path);
        issues.list.push({
          ...i,
          ...(i.line === undefined && pos?.line ? { line: pos.line, column: pos.column } : {}),
        });
      }
      return undefined;
    }
    throw e;
  }
}

function duration(issues: Issues, v: unknown, path: readonly (string | number)[]): number | undefined {
  try {
    return parseDuration(v as string);
  } catch {
    issues.add(path, "duration_invalid", `expected a duration like 30s, 15m, 4h or 7d, got ${JSON.stringify(v)}`);
    return undefined;
  }
}

function jsonPath(issues: Issues, v: unknown, path: readonly (string | number)[]): string | undefined {
  if (typeof v !== "string" || !v.startsWith("$")) {
    issues.add(path, "path_invalid", `expected a JSONPath starting with $, got ${JSON.stringify(v)}`);
    return undefined;
  }
  try {
    parsePath(v);
  } catch (e) {
    issues.add(path, "path_invalid", e instanceof SpecError ? (e.issues[0]?.message ?? e.message) : String(e));
    return undefined;
  }
  return v;
}

function stringList(
  issues: Issues,
  v: unknown,
  path: readonly (string | number)[],
  what: string,
): string[] | undefined {
  const list = typeof v === "string" ? [v] : v;
  if (!Array.isArray(list) || list.length === 0 || !list.every((x) => typeof x === "string" && x.length > 0)) {
    issues.add(path, "type", `expected ${what}: a non-empty string or a non-empty list of strings`);
    return undefined;
  }
  return list as string[];
}

function positiveInt(issues: Issues, v: unknown, path: readonly (string | number)[]): number | undefined {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 1) {
    issues.add(path, "type", `expected an integer >= 1, got ${JSON.stringify(v)}`);
    return undefined;
  }
  return v;
}

function onTimeout(issues: Issues, v: unknown, path: readonly (string | number)[]): "deny" | "allow" | undefined {
  if (v !== "deny" && v !== "allow") {
    issues.add(path, "enum", `expected "deny" or "allow", got ${JSON.stringify(v)}`);
    return undefined;
  }
  return v;
}

function normalizeRule(
  issues: Issues,
  id: string,
  raw: unknown,
  file: string | undefined,
  tenant?: string,
): Rule | undefined {
  const path = ["rules", id];
  if (!NAME.test(id))
    issues.add(
      path,
      "name_invalid",
      "rule ids start with a letter, digit or _ and use letters, digits and _ . : - * ? [ ] !",
    );
  // Shorthand inside `rules`: `lookup_*: allow`.
  if (isEffect(raw)) raw = { [raw]: id };
  if (!isPlainObject(raw)) {
    issues.add(path, "type", "expected a rule (a mapping with allow, ask or deny) or an effect string");
    return undefined;
  }
  checkKeys(issues, raw, RULE_KEYS, path);
  const effects = EFFECTS.filter((e) => raw[e] !== undefined);
  if (effects.length !== 1) {
    issues.add(
      path,
      effects.length === 0 ? "effect_missing" : "effect_ambiguous",
      effects.length === 0
        ? "a rule needs exactly one of allow, ask or deny, naming the tools it applies to"
        : `a rule has exactly one effect; found ${effects.join(" and ")}`,
    );
    return undefined;
  }
  const effect = effects[0] as Effect;
  if (tenant !== undefined && effect === "allow") {
    issues.add(
      [...path, "allow"],
      "overlay_allow",
      "tenant overlays can tighten the base policy but never loosen it: use ask or deny",
    );
  }
  const tools = stringList(issues, raw[effect], [...path, effect], "a tool name, glob or list");
  if (effect !== "ask") {
    for (const k of ASK_ONLY) {
      if (raw[k] !== undefined) issues.add([...path, k], "ask_only", `"${k}" only applies to ask rules`);
    }
  }
  const when = raw.when === undefined ? undefined : compileCondition(issues, raw.when, [...path, "when"], file);
  const unless = raw.unless === undefined ? undefined : compileCondition(issues, raw.unless, [...path, "unless"], file);
  let limit: LimitSpec | undefined;
  if (raw.limit !== undefined) {
    const l = raw.limit;
    const lp = [...path, "limit"];
    if (!isPlainObject(l)) issues.add(lp, "type", "expected a mapping { max, per, sum?, by? }");
    else {
      checkKeys(issues, l, LIMIT_KEYS, lp);
      const max = l.max;
      if (typeof max !== "number" || !Number.isFinite(max) || max < 0) {
        issues.add([...lp, "max"], "type", "expected a number >= 0");
      }
      const perMs = l.per === undefined ? undefined : duration(issues, l.per, [...lp, "per"]);
      if (l.per === undefined) issues.add([...lp, "per"], "required", "missing required key");
      const sum = l.sum === undefined ? undefined : jsonPath(issues, l.sum, [...lp, "sum"]);
      const by = l.by === undefined ? undefined : jsonPath(issues, l.by, [...lp, "by"]);
      if (l.unit !== undefined && !["usd", "count", "units"].includes(l.unit as string)) {
        issues.add([...lp, "unit"], "enum", 'expected "usd", "count" or "units"');
      }
      if (typeof max === "number" && perMs !== undefined) {
        limit = {
          max,
          perMs,
          per: l.per as string,
          ...(sum !== undefined ? { sum } : {}),
          ...(by !== undefined ? { by } : {}),
          ...(l.unit !== undefined ? { unit: l.unit as LimitSpec["unit"] } : {}),
        };
      }
    }
  }
  if (raw.reason !== undefined && typeof raw.reason !== "string")
    issues.add([...path, "reason"], "type", "expected a string");
  const approvers =
    raw.approver === undefined
      ? []
      : (stringList(issues, raw.approver, [...path, "approver"], "an approver name") ?? []);
  const quorum = raw.quorum === undefined ? undefined : positiveInt(issues, raw.quorum, [...path, "quorum"]);
  const timeoutMs = raw.timeout === undefined ? undefined : duration(issues, raw.timeout, [...path, "timeout"]);
  const ot = raw.on_timeout === undefined ? undefined : onTimeout(issues, raw.on_timeout, [...path, "on_timeout"]);
  if (tenant !== undefined && ot === "allow")
    issues.add(
      [...path, "on_timeout"],
      "overlay_on_timeout_allow",
      "tenant overlays can tighten the base policy but never loosen it: on_timeout: allow is not allowed here",
    );
  if (raw.grants !== undefined && typeof raw.grants !== "boolean")
    issues.add([...path, "grants"], "type", "expected true or false");
  if (raw.edits !== undefined && typeof raw.edits !== "boolean" && raw.edits !== "redacted")
    issues.add([...path, "edits"], "type", "expected true, false or redacted");
  if (!tools) return undefined;
  const doc: Record<string, unknown> = { [effect]: tools.length === 1 ? tools[0] : tools };
  for (const k of RULE_KEYS) if (k !== effect && raw[k] !== undefined) doc[k] = raw[k];
  const source = issues.source(path);
  return {
    id,
    effect,
    tools,
    toolMatcher: compileMatcher(toolPatternMatcher(tools), POLICY_MATCHER_OPTIONS),
    ...(when ? { when } : {}),
    ...(unless ? { unless } : {}),
    ...(limit ? { limit } : {}),
    ...(typeof raw.reason === "string" ? { reason: raw.reason } : {}),
    approvers: effect === "ask" ? (approvers.length > 0 ? approvers : ["default"]) : [],
    ...(quorum !== undefined ? { quorum } : {}),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(ot !== undefined ? { onTimeout: ot } : {}),
    edits: raw.edits === true || raw.edits === "redacted",
    ...(raw.edits === "redacted" ? { editsRedacted: true } : {}),
    ...(raw.grants === false ? { grants: false } : {}),
    ...(tenant !== undefined ? { tenant } : {}),
    ...(source ? { source } : {}),
    doc: tenant !== undefined ? { ...doc, tenant } : doc,
  };
}

function normalizeApprover(issues: Issues, name: string, raw: unknown): ApproverSpec | undefined {
  const path = ["approvers", name];
  if (!NAME.test(name))
    issues.add(
      path,
      "name_invalid",
      "approver names start with a letter, digit or _ and use letters, digits and _ . : - * ? [ ] !",
    );
  if (!isPlainObject(raw)) {
    issues.add(path, "type", "expected a mapping { channel, to?, members?, quorum?, timeout? }");
    return undefined;
  }
  checkKeys(issues, raw, APPROVER_KEYS, path);
  if (typeof raw.channel !== "string" || raw.channel.length === 0) {
    issues.add([...path, "channel"], raw.channel === undefined ? "required" : "type", "expected a channel name");
    return undefined;
  }
  if (raw.to !== undefined) {
    if (typeof raw.to !== "string") issues.add([...path, "to"], "type", "expected a string");
    else if (raw.to.startsWith("$")) jsonPath(issues, raw.to, [...path, "to"]);
  }
  let members: string[] | undefined;
  let permission: string | undefined;
  if (isPlainObject(raw.members)) {
    checkKeys(issues, raw.members, ["permission"], [...path, "members"]);
    if (typeof raw.members.permission !== "string" || raw.members.permission.length === 0) {
      issues.add([...path, "members", "permission"], "type", "expected a permission name the host reviewer checks");
    } else permission = raw.members.permission;
  } else if (raw.members !== undefined) {
    if (!Array.isArray(raw.members) || !raw.members.every((m) => typeof m === "string" && m.includes(":"))) {
      issues.add([...path, "members"], "type", 'expected a list of identities like "slack:U01ABC" or { permission }');
    } else members = raw.members as string[];
  }
  const quorum = raw.quorum === undefined ? undefined : positiveInt(issues, raw.quorum, [...path, "quorum"]);
  const timeoutMs = raw.timeout === undefined ? undefined : duration(issues, raw.timeout, [...path, "timeout"]);
  const ot = raw.on_timeout === undefined ? undefined : onTimeout(issues, raw.on_timeout, [...path, "on_timeout"]);
  if (raw.self_approval !== undefined && typeof raw.self_approval !== "boolean") {
    issues.add([...path, "self_approval"], "type", "expected a boolean");
  }
  if (raw.escalate !== undefined && typeof raw.escalate !== "string") {
    issues.add([...path, "escalate"], "type", "expected an approver name");
  }
  const source = issues.source(path);
  return {
    name,
    channel: raw.channel,
    ...(typeof raw.to === "string" ? { to: raw.to } : {}),
    ...(members ? { members } : {}),
    ...(permission !== undefined ? { permission } : {}),
    ...(quorum !== undefined ? { quorum } : {}),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(ot !== undefined ? { onTimeout: ot } : {}),
    ...(typeof raw.self_approval === "boolean" ? { selfApproval: raw.self_approval } : {}),
    ...(typeof raw.escalate === "string" ? { escalate: raw.escalate } : {}),
    ...(source ? { source } : {}),
  };
}

function normalizeTest(issues: Issues, raw: unknown, i: number): PolicyTest | undefined {
  const path = ["tests", i];
  if (!isPlainObject(raw)) {
    issues.add(path, "type", "expected a mapping { action, expect }");
    return undefined;
  }
  checkKeys(issues, raw, TEST_KEYS, path);
  if (!isPlainObject(raw.action) || typeof raw.action.tool !== "string") {
    issues.add([...path, "action"], "type", "expected an action with at least a tool name");
    return undefined;
  }
  let expect: PolicyTest["expect"] | undefined;
  if (isEffect(raw.expect)) expect = { effect: raw.expect };
  else if (isPlainObject(raw.expect) && isEffect(raw.expect.effect)) {
    checkKeys(issues, raw.expect, ["effect", "rules", "approvers"], [...path, "expect"]);
    expect = {
      effect: raw.expect.effect,
      ...(Array.isArray(raw.expect.rules) ? { rules: raw.expect.rules as string[] } : {}),
      ...(Array.isArray(raw.expect.approvers) ? { approvers: raw.expect.approvers as string[] } : {}),
    };
  } else {
    issues.add([...path, "expect"], "type", "expected allow, ask, deny or { effect, rules?, approvers? }");
    return undefined;
  }
  if (raw.facts !== undefined && !isPlainObject(raw.facts))
    issues.add([...path, "facts"], "type", "expected a mapping");
  const source = issues.source(path);
  return {
    ...(typeof raw.name === "string" ? { name: raw.name } : {}),
    action: raw.action,
    ...(isPlainObject(raw.facts) ? { facts: raw.facts } : {}),
    expect,
    ...(source ? { source } : {}),
  };
}

/** Validate and normalize one authored policy document. Throws `PolicyError` with every issue found. */
export function normalizeDocument(raw: unknown, options: NormalizeOptions = {}): PolicyDocument {
  const issues = new Issues(options);
  const file = options.file;
  if (isShorthand(raw)) raw = { rules: raw };
  if (!isPlainObject(raw)) {
    issues.add([], "type", "expected a policy: a mapping with rules, or a mapping of tool pattern to allow/ask/deny");
    throw new PolicyError(issues.list, file);
  }
  checkKeys(issues, raw, TOP_KEYS, []);
  if (raw.version !== undefined && raw.version !== 1) issues.add(["version"], "version", "only version 1 is supported");
  if (raw.default !== undefined && !isEffect(raw.default))
    issues.add(["default"], "enum", "expected allow, ask or deny");
  if (options.tenant !== undefined && raw.default !== undefined) {
    issues.add(["default"], "overlay_default", "tenant overlays add rules; the default comes from the base policy");
  }

  const approvers: ApproverSpec[] = [];
  if (raw.approvers !== undefined) {
    if (!isPlainObject(raw.approvers))
      issues.add(["approvers"], "type", "expected a mapping of approver name to settings");
    else
      for (const [name, a] of Object.entries(raw.approvers)) {
        const spec = normalizeApprover(issues, name, a);
        if (spec && options.tenant !== undefined && spec.onTimeout === "allow")
          issues.add(
            ["approvers", name, "on_timeout"],
            "overlay_on_timeout_allow",
            "tenant overlays can tighten the base policy but never loosen it: on_timeout: allow is not allowed here",
          );
        if (spec) approvers.push(spec);
      }
  }
  const risk: string[] = [];
  if (raw.risk !== undefined) {
    if (!Array.isArray(raw.risk) || !raw.risk.every((r) => typeof r === "string")) {
      issues.add(["risk"], "type", "expected a list of scorer names registered in code");
    } else risk.push(...(raw.risk as string[]));
  }
  const rules: Rule[] = [];
  if (raw.rules !== undefined) {
    if (!isPlainObject(raw.rules)) issues.add(["rules"], "type", "expected a mapping of rule id to rule");
    else
      for (const [id, r] of Object.entries(raw.rules)) {
        const rule = normalizeRule(issues, id, r, file, options.tenant);
        if (rule) rules.push(rule);
      }
  }
  const tests: PolicyTest[] = [];
  if (raw.tests !== undefined) {
    if (!Array.isArray(raw.tests)) issues.add(["tests"], "type", "expected a list");
    else
      raw.tests.forEach((t, i) => {
        const test = normalizeTest(issues, t, i);
        if (test) tests.push(test);
      });
  }
  let invariants: CompiledInvariant[] = [];
  if (raw.invariants !== undefined) {
    try {
      invariants = parseInvariants(raw.invariants, {
        at: ["invariants"],
        ...(file !== undefined ? { file } : {}),
        ...(options.locate ? { locate: options.locate } : {}),
      });
      invariants.forEach((inv, i) => {
        if (inv.kind === "followed_by") {
          issues.add(
            ["invariants", i, "followed_by"],
            "invariant_not_enforceable",
            "followed_by needs the rest of the run; HITL enforces before each action. Check it with Viewport Evals",
          );
        }
      });
      if (options.tenant !== undefined) invariants = invariants.map((inv) => ({ ...inv, tenant: options.tenant }));
    } catch (e) {
      if (!(e instanceof SpecError)) throw e;
      issues.list.push(...e.issues);
    }
  }
  const secrets: SecretDeclaration[] = [];
  if (raw.secrets !== undefined) {
    if (!isPlainObject(raw.secrets)) issues.add(["secrets"], "type", "expected a mapping of tool pattern to JSONPaths");
    else
      for (const [pattern, v] of Object.entries(raw.secrets)) {
        const list = typeof v === "string" ? [v] : v;
        if (!Array.isArray(list) || list.length === 0 || !list.every((x) => typeof x === "string")) {
          issues.add(["secrets", pattern], "type", "expected a JSONPath or a list of them, e.g. $.args.card.number");
          continue;
        }
        const paths: string[] = [];
        list.forEach((path, i) => {
          const at = typeof v === "string" ? ["secrets", pattern] : ["secrets", pattern, i];
          if (!(path as string).startsWith("$")) {
            issues.add(
              at,
              "path_invalid",
              `expected a JSONPath over the action, e.g. $.args.cvv, got ${JSON.stringify(path)}`,
            );
            return;
          }
          try {
            checkSecretPath(path as string);
            paths.push(path as string);
          } catch (e) {
            issues.add(at, "path_invalid", e instanceof SpecError ? (e.issues[0]?.message ?? e.message) : String(e));
          }
        });
        secrets.push({
          tools: [pattern],
          toolMatcher: compileMatcher(toolPatternMatcher([pattern]), POLICY_MATCHER_OPTIONS),
          paths,
        });
      }
  }
  if (issues.list.length > 0) throw new PolicyError(issues.list, file);
  return {
    ...(secrets.length > 0 ? { secrets } : {}),
    ...(isEffect(raw.default) ? { default: raw.default } : {}),
    rules,
    invariants,
    approvers,
    risk,
    tests,
    ...(file !== undefined ? { file } : {}),
  };
}

export interface MergedPolicy {
  default: Effect;
  rules: Rule[];
  approvers: Map<string, ApproverSpec>;
  risk: string[];
  tests: PolicyTest[];
  invariants: CompiledInvariant[];
  /** Declared secrets from every document (union). */
  secrets: SecretDeclaration[];
  digest: string;
  /** Context and actor paths that any rule reads; they become part of the action digest. */
  boundPaths: string[];
  files: string[];
}

export interface MergeOptions {
  /** Overrides the files' defaults. */
  default?: Effect;
  /** Approver names registered in code (they need no YAML entry). */
  knownApprovers?: Iterable<string>;
  /** Scorer names registered in code. When given, unknown names in `risk` are load errors. */
  knownScorers?: Iterable<string>;
}

/** Merge documents: union of rules and approvers (duplicates are errors), most restrictive default. */
export function mergeDocuments(docs: readonly PolicyDocument[], options: MergeOptions = {}): MergedPolicy {
  const issues: SpecIssue[] = [];
  const rules: Rule[] = [];
  const seenRules = new Map<string, string | undefined>();
  const approvers = new Map<string, ApproverSpec>();
  const risk: string[] = [];
  const tests: PolicyTest[] = [];
  const invariants: CompiledInvariant[] = [];
  const secrets: SecretDeclaration[] = [];
  let def: Effect | undefined;
  for (const doc of docs) {
    secrets.push(...(doc.secrets ?? []));
    for (const r of doc.rules) {
      if (seenRules.has(r.id)) {
        issues.push({
          path: `rules.${r.id}`,
          code: "duplicate_rule",
          message: `rule id "${r.id}" is also defined in ${seenRules.get(r.id) ?? "another document"}`,
          ...(r.source ?? {}),
        });
        continue;
      }
      seenRules.set(r.id, doc.file);
      rules.push(r);
    }
    for (const a of doc.approvers) {
      if (approvers.has(a.name)) {
        issues.push({
          path: `approvers.${a.name}`,
          code: "duplicate_approver",
          message: `approver "${a.name}" is defined twice`,
          ...(a.source ?? {}),
        });
        continue;
      }
      approvers.set(a.name, a);
    }
    for (const s of doc.risk) if (!risk.includes(s)) risk.push(s);
    tests.push(...doc.tests);
    for (const inv of doc.invariants ?? []) {
      if (invariants.some((x) => x.name === inv.name)) {
        issues.push({
          path: "invariants",
          code: "duplicate_invariant",
          message: `invariant "${inv.name}" is defined in more than one policy file`,
          ...(inv.source ?? {}),
        });
        continue;
      }
      invariants.push(inv);
    }
    if (doc.default) def = def === undefined ? doc.default : mostRestrictive(def, doc.default);
  }
  const known = new Set(options.knownApprovers ?? []);
  known.add("default");
  for (const r of rules) {
    for (const a of r.approvers) {
      if (!approvers.has(a) && !known.has(a)) {
        const s = suggest(a, [...approvers.keys(), ...known]);
        issues.push({
          path: `rules.${r.id}.approver`,
          code: "unknown_approver",
          message: `unknown approver "${a}". Define it under approvers: or register it in code`,
          ...(s ? { suggestion: s } : {}),
          ...(r.source ?? {}),
        });
      }
    }
  }
  for (const a of approvers.values()) {
    if (a.escalate !== undefined && !approvers.has(a.escalate) && !known.has(a.escalate)) {
      issues.push({
        path: `approvers.${a.name}.escalate`,
        code: "unknown_approver",
        message: `unknown approver "${a.escalate}"`,
        ...(a.source ?? {}),
      });
    }
  }
  if (options.knownScorers) {
    const scorers = new Set(options.knownScorers);
    for (const s of risk) {
      if (!scorers.has(s)) {
        issues.push({
          path: "risk",
          code: "unknown_scorer",
          message: `unknown risk scorer "${s}". Register it with gate.scorer("${s}", fn)`,
        });
      }
    }
  }
  if (issues.length > 0) throw new PolicyError(issues);
  const effective: Effect = options.default ?? def ?? "deny";
  const digestDoc = {
    default: effective,
    rules: Object.fromEntries(
      [...rules].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)).map((r) => [r.id, r.doc]),
    ),
    approvers: Object.fromEntries(
      [...approvers.values()].sort((a, b) => (a.name < b.name ? -1 : 1)).map(({ source: _s, ...a }) => [a.name, a]),
    ),
    risk: [...risk].sort(),
    ...(invariants.length > 0 ? { invariants: invariants.map((i) => i.doc) } : {}),
    ...(secrets.length > 0
      ? { secrets: secrets.map((d) => ({ tools: d.tools, paths: d.paths })).sort((a, b) => (jcs(a) < jcs(b) ? -1 : 1)) }
      : {}),
  };
  return {
    secrets,
    default: effective,
    rules,
    approvers,
    risk,
    tests,
    invariants,
    digest: jcsDigest(digestDoc),
    boundPaths: collectBoundPaths(rules),
    files: docs.map((d) => d.file).filter((f): f is string => f !== undefined),
  };
}

const OPS: ReadonlySet<string> = new Set(MATCHER_OPERATORS);
const isOperatorObject = (v: unknown): boolean =>
  isPlainObject(v) && Object.keys(v).length > 0 && Object.keys(v).every((k) => OPS.has(k));

/**
 * The context and actor fields the policy reads. A partial pattern `{ context: { env: ... } }` binds
 * `context.env`; anything less structured (operators at the top, `jsonpath`, `any_of`) binds the whole object.
 */
export function collectBoundPaths(rules: readonly Rule[]): string[] {
  const out = new Set<string>();
  const visit = (spec: unknown): void => {
    if (!isPlainObject(spec)) return;
    if (isOperatorObject(spec)) {
      if (isPlainObject(spec.fields)) visit(spec.fields);
      else {
        out.add("context");
        out.add("actor");
      }
      return;
    }
    for (const key of ["context", "actor"] as const) {
      const sub = spec[key];
      if (sub === undefined) continue;
      if (isPlainObject(sub) && !isOperatorObject(sub)) for (const k of Object.keys(sub)) out.add(`${key}.${k}`);
      else if (isPlainObject(sub) && isPlainObject(sub.fields))
        for (const k of Object.keys(sub.fields)) out.add(`${key}.${k}`);
      else out.add(key);
    }
  };
  for (const r of rules) {
    visit(r.when?.spec);
    visit(r.unless?.spec);
    if (r.limit?.by) {
      const m = /^\$\.(context|actor)(?:\.([A-Za-z_][A-Za-z0-9_]*))?/.exec(r.limit.by);
      if (m) out.add(m[2] ? `${m[1]}.${m[2]}` : (m[1] as string));
    }
  }
  // A whole-object binding subsumes its fields.
  return [...out].filter((p) => !(p.includes(".") && out.has(p.split(".")[0] as string))).sort();
}
