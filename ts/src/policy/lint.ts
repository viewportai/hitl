import { match } from "@viewportai/core";
import { identityChannel } from "../approval/lifecycle.js";
import type { Rule } from "./normalize.js";
import type { Policy } from "./policy.js";

export interface LintFinding {
  level: "error" | "warning";
  code: string;
  /** Issue path in the policy, e.g. `rules.large-refunds.on_timeout`. */
  path: string;
  message: string;
  file?: string;
  line?: number;
  column?: number;
}

export interface LintOptions {
  /** Channel names that will be configured (enables the reachable-approver check). */
  channels?: readonly string[];
  /** Channel kinds by name (`webhook`, `slack`, ...). A channel named `webhook` is a webhook when absent. */
  channelKinds?: Readonly<Record<string, string>>;
  /** The channel the implicit `default` approver uses, when known. */
  defaultChannel?: string;
  /** Approver names registered in code. */
  codeApprovers?: readonly string[];
  /** Tool names and input schemas the agent has (enables coverage and dead-path checks). */
  tools?: readonly { name: string; input_schema?: Record<string, unknown> }[];
}

const isGlob = (p: string): boolean => /[*?[]/.test(p);
const unconditional = (r: Rule): boolean => !r.when && !r.unless && !r.limit && r.tenant === undefined;

/** Does deny rule `d` fully cover allow pattern `p`? Exact for literal patterns, conservative for globs. */
function covers(d: Rule, p: string): boolean {
  if (!isGlob(p)) return d.toolMatcher.match(p).passed;
  return d.tools.some((t) => t === "*" || t === p);
}

/** Paths a matcher reads under `args`: `{ args: { amount: ... } }` gives `amount`. */
export function argPaths(spec: unknown): string[] {
  if (typeof spec !== "object" || spec === null || Array.isArray(spec)) return [];
  const args = (spec as Record<string, unknown>).args;
  if (typeof args !== "object" || args === null || Array.isArray(args)) return [];
  return Object.keys(args).filter(
    (k) => !["equals", "fields", "jsonpath", "any_of", "all_of", "not", "exists", "is"].includes(k),
  );
}

/** Lint a loaded policy. Schema errors never get here: they are `PolicyError` at load. */
/** A `to:` JSONPath that can read the args: `$.args`, `$['args']`, `$["args"]`, or a wildcard in its place. */
const MODEL_ROUTED = /^\$(?:\.args(?=$|[.[])|\[\s*['"]args['"]\s*\]|\.\*|\[\s*\*\s*\])/;

export function lintPolicy(policy: Policy, options: LintOptions = {}): LintFinding[] {
  const out: LintFinding[] = [];
  const at = (r: Rule, suffix = "") => ({ path: `rules.${r.id}${suffix}`, ...(r.source ?? {}) });
  if (policy.default === "allow") {
    out.push({
      level: "warning",
      code: "default_allow",
      path: "default",
      message: "default: allow lets every unmentioned tool run; prefer deny",
    });
  }
  for (const a of policy.approvers.values()) {
    // Identities are namespaced by the receiving channel's name (`<channel>:<user>`): a members entry from another
    // channel can never answer for this approver.
    for (const [i, m] of (a.members ?? []).entries()) {
      const ch = identityChannel(m);
      if (ch !== "" && ch !== a.channel && !m.startsWith("auto:"))
        out.push({
          level: "error",
          code: "member_channel",
          path: `approvers.${a.name}.members[${i}]`,
          message: `"${m}" answers on channel "${ch}", but approver ${a.name} is on "${a.channel}": write ${a.channel}:<user>`,
          ...(a.source ?? {}),
        });
    }
    if ((a.members === undefined || a.members.length === 0) && a.permission === undefined)
      out.push({
        level: "warning",
        code: "open_approver",
        path: `approvers.${a.name}`,
        message: `approver ${a.name} has no members: anyone who can answer on "${a.channel}" counts as ${a.name}`,
        ...(a.source ?? {}),
      });
    // A destination read from the args lets the model pick who is asked.
    if (typeof a.to === "string" && MODEL_ROUTED.test(a.to))
      out.push({
        level: "warning",
        code: "model_routed_approver",
        path: `approvers.${a.name}.to`,
        message: "approval routing reads model-written args; route from context instead",
        ...(a.source ?? {}),
      });
    const kind = options.channelKinds?.[a.channel] ?? (a.channel === "webhook" ? "webhook" : undefined);
    if (kind === "webhook" && (a.quorum ?? 1) > 1) {
      out.push({
        level: "error",
        code: "shared_secret_quorum",
        path: `approvers.${a.name}.quorum`,
        message: `quorum ${a.quorum} on webhook channel "${a.channel}": one shared secret is one identity, so it can never supply ${a.quorum} distinct approvals; use a channel that authenticates people`,
        ...(a.source ?? {}),
      });
    }
  }
  // A rule-level quorum routed to an approver on a webhook channel is the same impossible quorum.
  const kindOf = (channel: string | undefined) =>
    channel === undefined
      ? undefined
      : (options.channelKinds?.[channel] ?? (channel === "webhook" ? "webhook" : undefined));
  for (const r of policy.rules) {
    if (r.effect !== "ask" || (r.quorum ?? 1) <= 1) continue;
    for (const name of r.approvers) {
      const spec = policy.approvers.get(name);
      const channel = spec?.channel ?? (name === "default" ? options.defaultChannel : undefined);
      if (kindOf(channel) !== "webhook") continue;
      out.push({
        level: "error",
        code: "shared_secret_quorum",
        ...at(r, ".quorum"),
        message: `quorum ${r.quorum} routes to approver "${name}" on webhook channel "${channel}": one shared secret is one identity, so it can never supply ${r.quorum} distinct approvals`,
      });
    }
  }
  const denies = policy.rules.filter((r) => r.effect === "deny" && unconditional(r));
  for (const r of policy.rules) {
    const onTimeout =
      r.onTimeout ?? r.approvers.map((a) => policy.approvers.get(a)?.onTimeout).find((x) => x === "allow");
    if (r.effect === "ask" && onTimeout === "allow") {
      out.push({
        level: "warning",
        code: "fail_open_timeout",
        ...at(r, ".on_timeout"),
        message: "on_timeout: allow runs the action when nobody answers (fail open)",
      });
    }
    if (r.effect === "allow") {
      const dead = r.tools.filter((p) => denies.some((d) => covers(d, p)));
      if (dead.length === r.tools.length) {
        out.push({
          level: "warning",
          code: "allow_shadowed",
          ...at(r),
          message: `an unconditional deny covers every tool this rule allows (${dead.join(", ")})`,
        });
      }
    }
    if (r.effect === "ask" && options.channels) {
      for (const name of r.approvers) {
        const spec = policy.approvers.get(name);
        const coded = options.codeApprovers?.includes(name) ?? false;
        const reachable =
          coded || (spec ? options.channels.includes(spec.channel) : name === "default" && options.channels.length > 0);
        if (!reachable) {
          out.push({
            level: "error",
            code: "approver_unreachable",
            ...at(r, ".approver"),
            message: `approver "${name}" has no configured channel; asks will be denied (hitl.no_approver)`,
          });
        }
      }
    }
  }
  for (const a of policy.approvers.values()) {
    if (a.onTimeout === "allow") {
      out.push({
        level: "warning",
        code: "fail_open_timeout",
        path: `approvers.${a.name}.on_timeout`,
        ...(a.source ?? {}),
        message: "on_timeout: allow runs the action when nobody answers (fail open)",
      });
    }
  }
  for (const inv of policy.invariants) {
    for (const w of inv.warnings) {
      out.push({
        level: "warning",
        code: w.code,
        path: w.path,
        message: w.message,
        ...(w.file !== undefined ? { file: w.file } : {}),
        ...(w.line !== undefined ? { line: w.line, column: w.column ?? 1 } : {}),
      });
    }
  }
  if (options.tools) {
    for (const t of options.tools) {
      if (!policy.rules.some((r) => r.toolMatcher.match(t.name).passed)) {
        out.push({
          level: "warning",
          code: "tool_uncovered",
          path: "rules",
          message: `no rule mentions tool "${t.name}"; it is ${policy.default === "deny" ? "denied" : policy.default}`,
        });
      }
    }
    for (const r of policy.rules) {
      if (!r.when) continue;
      for (const p of argPaths(r.when.spec)) {
        const named = options.tools.filter((t) => r.toolMatcher.match(t.name).passed);
        const known = named.filter((t) => t.input_schema && typeof t.input_schema.properties === "object");
        if (
          known.length > 0 &&
          known.every((t) => !match({ fields: { [p]: { exists: true } } }, t.input_schema?.properties).passed)
        ) {
          // On an ask or deny rule a dead path silently turns the gate off (a misspelled field): an error.
          out.push({
            level: r.effect === "allow" ? "warning" : "error",
            code: "dead_path",
            ...at(r, ".when"),
            message: `args.${p} is in no input schema of the tools this rule names; the rule never applies`,
          });
        }
      }
    }
  }
  return out;
}
