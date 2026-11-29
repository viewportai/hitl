"""Pure policy evaluation: every rule is evaluated, the most restrictive applied effect wins, and
anything undecidable fails closed. No IO: facts (limit usage, grants) are an argument. The twin of
``ts/src/policy/evaluate.ts``; decisions, traces and reasons are pinned by ``spec/conformance/policy-eval``."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Final, Literal, TypeAlias, cast

from viewportai.core import MatchResult, ViewportError, format_number, jcs, query_path

from .._types import Action, Effect, Grant, OnTimeout, Requirement, requirement_rules
from ..invariants._evaluate import InvariantFacts, InvariantResult, check_invariants
from ._masked import Masked, failure_line, touches_masked
from ._normalize import MergedPolicy, Rule, effect_rank

if TYPE_CHECKING:
    from collections.abc import Sequence

RuleStatus: TypeAlias = Literal["match", "no_match", "unknown"]


@dataclass(frozen=True, slots=True)
class Facts:
    """What the gate loads from the store before evaluating. Pure evaluation takes it as an argument."""

    usage: Mapping[str, float] | None = None
    """Committed plus reserved usage in the current window, by rule id, for rules with a ``limit``."""
    grants: Sequence[Grant] | None = None
    """Live grants already filtered to the action's scope and tenant."""
    action_digest: str | None = None
    """The action's match digest, so ``exact`` grants can be checked."""
    invariants: InvariantFacts | None = None
    """Facts for ``invariants:``. Without them, ``after`` and ``limit`` invariants that apply fail closed."""

    @staticmethod
    def of(value: Facts | Mapping[str, Any] | None) -> Facts:
        """Facts from the wire form used by policy tests and vectors (``usage``, ``grants``, ``action_digest``)."""
        if value is None:
            return Facts()
        if isinstance(value, Facts):
            return value
        grants = value.get("grants")
        digest = value.get("action_digest")
        return Facts(
            usage=value.get("usage"),
            grants=[g if isinstance(g, Grant) else Grant.model_validate(g) for g in grants]
            if grants is not None
            else None,
            action_digest=digest if isinstance(digest, str) else None,
        )


@dataclass(frozen=True, slots=True)
class RuleTrace:
    """How one rule fared: matched, not matched, or unknown (undecidable), and whether it applied."""

    rule: str
    effect: Effect
    status: RuleStatus
    applied: bool
    why: str
    """One line: which part did not match, or what could not be decided."""

    def to_json(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "effect": self.effect,
            "status": self.status,
            "applied": self.applied,
            "why": self.why,
        }


@dataclass(frozen=True, slots=True)
class Decision:
    """The pure output of policy evaluation. A value, never an exception."""

    effect: Effect
    rules: tuple[str, ...]
    """Every rule that produced the winning effect."""
    reason: str
    risk: int
    requirements: tuple[Requirement, ...]
    policy_digest: str
    limited: tuple[str, ...] = ()
    """Applied ask rules that carry a limit: grants never bypass them."""
    edits: bool = False
    timeout_ms: int | None = None
    on_timeout: OnTimeout = "deny"
    trace: tuple[RuleTrace, ...] = field(default=(), repr=False)
    edits_redacted: bool = False
    """Every applied ask rule says ``edits: redacted``: edits stay allowed over redacted args."""

    @property
    def allowed(self) -> bool:
        return self.effect == "allow"

    @property
    def denied(self) -> bool:
        return self.effect == "deny"

    @property
    def needs_approval(self) -> bool:
        return self.effect == "ask"

    def explain(self) -> str:
        """Multi-line trace: the outcome, then each rule with matched / not matched / unknown and why."""
        head = f"{self.effect.upper()}{' by ' + ', '.join(self.rules) if self.rules else ''}: {self.reason}"
        lines = [
            f"  {'*' if t.applied else ' '} {t.rule} ({t.effect}): {t.status.replace('_', ' ', 1)}"
            f"{'. ' + t.why if t.why else ''}"
            for t in self.trace
        ]
        if self.requirements:
            needs = ", ".join(
                f"{r.approver} x{r.quorum} ({', '.join(requirement_rules(r))})" for r in self.requirements
            )
            lines.append(f"  needs: {needs}")
        return "\n".join([head, *lines])

    def to_json(self) -> dict[str, Any]:
        """The decision as wire JSON (what conformance compares)."""
        return {
            "effect": self.effect,
            "rules": list(self.rules),
            "reason": self.reason,
            "risk": self.risk,
            "requirements": [r.to_json() for r in self.requirements],
            "policy_digest": self.policy_digest,
            "limited": list(self.limited),
            "edits": self.edits,
            **({"edits_redacted": True} if self.edits and self.edits_redacted else {}),
            "timeout_ms": self.timeout_ms,
            "on_timeout": self.on_timeout,
            "trace": [t.to_json() for t in self.trace],
        }


def match_target(action: Action) -> dict[str, Any]:
    """The document ``when`` and ``unless`` match against. Absent fields stay absent (missing is not null)."""
    doc: dict[str, Any] = {}
    if "args" in action.model_fields_set:
        doc["args"] = action.args
    if action.actor is not None:
        doc["actor"] = action.actor.to_json()
    if action.resource is not None:
        doc["resource"] = action.resource
    if action.tenant is not None:
        doc["tenant"] = action.tenant
    if action.context is not None:
        doc["context"] = action.context
    doc["risk"] = action.risk if action.risk is not None else 0
    return doc


def path_target(action: Action) -> dict[str, Any]:
    """The document JSONPath in ``limit.sum``, ``limit.by`` and ``to:`` resolves against: the whole action."""
    doc: dict[str, Any] = {"tool": action.tool, **match_target(action)}
    if action.call_id is not None:
        doc["call_id"] = action.call_id
    return doc


def _first_line(r: MatchResult, masked: Masked | None = None) -> str:
    if not r.failures:
        return ""
    return failure_line(r.failures[0], masked)


def _unknown_line(r: MatchResult, masked: Masked | None = None) -> str:
    for f in r.failures:
        if f.status == "unknown":
            return failure_line(f, masked)
    return _first_line(r, masked)


def _sum_masked(sum_path: str | None, masked: Masked | None) -> bool:
    """Does a ``limit.sum`` JSONPath (``$.args.amount``) point at a masked value? Then the amount is not printed."""
    return masked is not None and sum_path is not None and touches_masked(masked, re.sub(r"^\$\.?", "", sum_path))


def _is_amount(v: object) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool) and math.isfinite(v) and v >= 0


def limit_amount(rule: Rule, action: Action) -> float | None:
    """The amount this action adds to a limit: the ``sum`` value, or 1 for counts. ``None`` means undecidable."""
    if rule.limit is None:
        return None
    if rule.limit.sum is None:
        return 1
    nodes = query_path(path_target(action), rule.limit.sum)
    v = nodes[0] if len(nodes) == 1 else None
    return float(v) if _is_amount(v) else None  # type: ignore[arg-type]


def limit_partition(rule: Rule, action: Action) -> str:
    """The partition key value for ``limit.by``, as a string. Missing values partition together under ``-``."""
    if rule.limit is None or rule.limit.by is None:
        return "*"
    nodes = query_path(path_target(action), rule.limit.by)
    if len(nodes) != 1:
        return "-"
    v = nodes[0]
    if isinstance(v, str):
        return v
    # Non-strings serialize with JCS, so key order never splits one partition into two (same in both languages).
    try:
        return jcs(v)
    except ViewportError:
        return "-"


_RUNTIME_HINTS: Final[Mapping[str, str]] = {
    "in": "any_of (of equals)",
    "enum": "any_of (of equals)",
    "max": "lte",
    "maximum": "lte",
    "min": "gte",
    "minimum": "gte",
}
"""Common field names that are also other languages' operators: used by mistake, a did-you-mean in the reason."""


def _operator_hint(spec: object, r: MatchResult) -> str:
    """A did-you-mean for an indeterminate field pattern: ``{ in: [...] }`` applied to a string compares it to an
    object and can never decide. Best effort, for field paths written directly in the condition."""
    f = next((x for x in r.failures if x.status == "unknown"), None)
    if f is None or "expected an object" not in f.message:
        return ""
    node: object = spec
    for seg in (x for x in re.split(r"[.\[\]]", f.path) if x):
        if not isinstance(node, Mapping):
            return ""
        node = cast("Mapping[str, object]", node).get(seg)
    if not isinstance(node, Mapping):
        return ""
    for k in cast("Mapping[str, object]", node):
        op = _RUNTIME_HINTS.get(str(k).lower())
        if op:
            return f"; the field pattern {{ {k}: ... }} was applied to a non-object, did you mean {op}?"
    return ""


def rule_scope_matches(rule: Rule, action: Action) -> bool:
    """Does the rule's tenant, tool pattern and ``when`` match, ignoring ``unless`` and ``limit``? Limit accounting."""
    if rule.tenant is not None and action.tenant != rule.tenant:
        return False
    if rule.tool_matcher.match(action.tool).status == "fail":
        return False
    if rule.when is None:
        return True
    return rule.when.match(match_target(action)).status != "fail"


def _num(v: float) -> str:
    return format_number(int(v) if float(v).is_integer() else v)


def _evaluate_rule(
    rule: Rule, action: Action, target: Mapping[str, Any], facts: Facts, masked: Masked | None = None
) -> RuleTrace:
    def t(status: RuleStatus, why: str) -> RuleTrace:
        applied = status == "match" if rule.effect == "allow" else status != "no_match"
        return RuleTrace(rule=rule.id, effect=rule.effect, status=status, applied=applied, why=why)

    if rule.tenant is not None and action.tenant != rule.tenant:
        return t("no_match", f"only for tenant {rule.tenant}")
    # Unknown never produces an allow: an undecidable tool pattern makes the rule indeterminate (an allow rule does not
    # apply, a deny or ask rule does), like ``when``.
    tool = rule.tool_matcher.match(action.tool)
    if tool.status == "fail":
        return t("no_match", f'tool "{action.tool}" is not {" or ".join(rule.tools)}')
    status: RuleStatus = "unknown" if tool.status == "unknown" else "match"
    why = f'indeterminate: tool "{action.tool}" against {" or ".join(rule.tools)}' if tool.status == "unknown" else ""
    if rule.when is not None:
        r = rule.when.match(target)
        if r.status == "fail":
            return t("no_match", _first_line(r, masked))
        if r.status == "unknown":
            status = "unknown"
            why = f"indeterminate: {_unknown_line(r, masked)}{_operator_hint(rule.when.spec, r)}"
    if rule.unless is not None:
        r = rule.unless.match(target)
        # unless: pass means the exception applies. Unknown fails closed by effect: the rule is indeterminate, so an
        # allow rule does not apply (an undecidable exception never keeps an allow) and a deny or ask rule does.
        if r.status == "pass":
            return t("no_match", "unless matched")
        if r.status == "unknown":
            status = "unknown"
            why = f"indeterminate unless: {_unknown_line(r, masked)}{_operator_hint(rule.unless.spec, r)}"
    if rule.limit is not None:
        amount = limit_amount(rule, action)
        usage = facts.usage.get(rule.id) if facts.usage is not None else None
        if amount is None:
            status = "unknown"
            why = f"indeterminate: {rule.limit.sum} is not a non-negative number"
        elif usage is None:
            status = "unknown"
            why = "indeterminate: limit usage unavailable"
        elif usage + amount <= rule.limit.max:
            return t(
                "no_match",
                f"within limit (amount masked) per {rule.limit.per}"
                if _sum_masked(rule.limit.sum, masked)
                else f"within limit: {_num(usage)} + {_num(amount)} <= {_num(rule.limit.max)} per {rule.limit.per}",
            )
        elif status == "match":
            why = (
                f"over limit (amount masked): at most {_num(rule.limit.max)} per {rule.limit.per}"
                if _sum_masked(rule.limit.sum, masked)
                else f"over limit: {_num(usage)} + {_num(amount)} > {_num(rule.limit.max)} per {rule.limit.per}"
            )
    return t(status, why)


def evaluate_policy(
    policy: MergedPolicy,
    action: Action,
    facts: Facts | None = None,
    *,
    default_timeout_ms: int | None = None,
    masked: Masked | None = None,
) -> Decision:
    """Pure policy evaluation. Every rule is evaluated; the most restrictive applied effect wins (deny > ask > allow);
    no applied rule means the policy default. Ask rules combine: every applied ask rule's requirements are needed."""
    facts = facts or Facts()
    target = match_target(action)
    trace = tuple(_evaluate_rule(r, action, target, facts, masked) for r in policy.rules)
    applied = [t for t in trace if t.applied]
    risk = action.risk if action.risk is not None else 0
    effect: Effect = policy.default
    winners: list[RuleTrace] = []
    if applied:
        effect = "allow"
        for t in applied:
            if effect_rank(t.effect) > effect_rank(effect):
                effect = t.effect
        winners = [t for t in applied if t.effect == effect]
    by_id = {r.id: r for r in policy.rules}
    winner_rules = [by_id[w.rule] for w in winners]

    def reason_from() -> str:
        if not winners:
            return f"No rule matched; the default is {policy.default}"
        with_reason = next((r for r in winner_rules if r.reason), None)
        unknown = next((w for w in winners if w.status == "unknown"), None)
        if with_reason is not None and with_reason.reason and unknown is None:
            return with_reason.reason
        if unknown is not None:
            if with_reason is not None and with_reason.reason:
                return f"{with_reason.reason} ({unknown.why})"
            return f"Rule {unknown.rule}: {unknown.why}"
        return f"Rule {winners[0].rule} says {effect}"

    requirements: list[Requirement] = []
    limited: list[str] = []
    edits = False
    edits_redacted = False
    timeout_ms: int | None = None
    on_timeout: OnTimeout = "deny"
    if effect == "ask":
        asks = winner_rules
        limited = [r.id for r in asks if r.limit is not None]
        seen: set[tuple[str, str]] = set()
        timeouts: list[int] = []
        on_timeouts: list[OnTimeout] = []
        for r in asks:
            for name in r.approvers:
                spec = policy.approvers.get(name)
                if (r.id, name) in seen:
                    continue
                seen.add((r.id, name))
                quorum = r.quorum or (spec.quorum if spec and spec.quorum else None) or 1
                requirements.append(Requirement(rule=r.id, approver=name, quorum=quorum, satisfied=False))
                tm = r.timeout_ms if r.timeout_ms is not None else (spec.timeout_ms if spec else None)
                tm = tm if tm is not None else default_timeout_ms
                if tm is not None:
                    timeouts.append(tm)
                on_timeouts.append(r.on_timeout or (spec.on_timeout if spec else None) or "deny")
        if not asks:
            requirements = [Requirement(rule="default", approver="default", quorum=1, satisfied=False)]
            spec = policy.approvers.get("default")
            tm = spec.timeout_ms if spec and spec.timeout_ms is not None else default_timeout_ms
            if tm is not None:
                timeouts.append(tm)
            on_timeouts.append((spec.on_timeout if spec else None) or "deny")
        requirements = merge_requirements(requirements)
        edits = bool(asks) and all(r.edits for r in asks)
        edits_redacted = edits and all(r.edits_redacted for r in asks)
        timeout_ms = min(timeouts) if timeouts else None
        on_timeout = "allow" if on_timeouts and all(o == "allow" for o in on_timeouts) else "deny"

        # Grants turn ask into allow, never deny into anything, never bypass a limit, and only cover the
        # requirements the remembered approval itself satisfied: every {rule, approver} of this decision must be
        # in the grant.
        grantable = all(r.grants for r in asks)
        if not limited and grantable and facts.grants:

            def covers(g: Grant) -> bool:
                # Only quorum-1 requirements are grantable; a pair granted at quorum 1 no longer applies once the
                # policy raises that requirement's quorum.
                have = {(h.rule, h.approver) for h in g.requirements or () if h.quorum == 1}
                return g.requirements is not None and all(
                    q.quorum == 1 and all((rule, q.approver) in have for rule in requirement_rules(q))
                    for q in requirements
                )

            grant = next(
                (
                    g
                    for g in facts.grants
                    if g.revoked_at is None
                    and g.tool == action.tool
                    and (
                        g.match == "tool"
                        or (facts.action_digest is not None and g.action_digest == facts.action_digest)
                    )
                    and covers(g)
                ),
                None,
            )
            if grant is not None:
                return Decision(
                    effect="allow",
                    rules=(f"grant:{grant.id}",),
                    reason=f"Allowed by a remembered approval ({grant.approval_id})",
                    risk=risk,
                    requirements=(),
                    policy_digest=policy.digest,
                    trace=trace,
                )
    return Decision(
        effect=effect,
        rules=tuple(w.rule for w in winners),
        reason=reason_from(),
        risk=risk,
        requirements=tuple(requirements),
        policy_digest=policy.digest,
        limited=tuple(limited),
        edits=edits,
        timeout_ms=timeout_ms,
        on_timeout=on_timeout,
        trace=trace,
        edits_redacted=edits_redacted,
    )


def apply_invariants(
    policy: MergedPolicy,
    action: Action,
    decision: Decision,
    facts: Facts | None = None,
    *,
    default_timeout_ms: int | None = None,
) -> Decision:
    """Apply invariants to a rule decision. A deny violation denies (``rules: ("invariant:<name>",)``); an ask
    violation asks the ``default`` approver (a human may approve). Grants never bypass invariants. Every invariant
    appears in the trace."""
    if not policy.invariants:
        return decision
    f = (facts.invariants if facts is not None else None) or InvariantFacts()
    own = f.self_status
    if own is None and f.own_outcomes and decision.effect == "allow":
        own = "allowed"
    results = check_invariants(policy.invariants, action, replace(f, self_status=own))
    trace = (
        *decision.trace,
        *(
            RuleTrace(
                rule=f"invariant:{r.name}",
                effect=r.effect,
                status="match" if r.status == "violated" else "no_match",
                applied=r.status == "violated",
                why=f"violated: {r.why}" if r.status == "violated" else r.why,
            )
            for r in results
        ),
    )
    violated = [r for r in results if r.status == "violated"]
    denies = [r for r in violated if r.effect == "deny"]
    asks = [r for r in violated if r.effect == "ask"]

    def ids(rs: list[InvariantResult]) -> tuple[str, ...]:
        return tuple(f"invariant:{r.name}" for r in rs)

    def reason(r: InvariantResult) -> str:
        return f'Invariant "{r.name}" would be violated: {r.why}'

    if denies:
        if decision.effect == "deny":
            return replace(decision, rules=(*decision.rules, *ids(denies)), trace=trace)
        return replace(
            decision,
            effect="deny",
            rules=ids(denies),
            reason=reason(denies[0]),
            requirements=(),
            edits=False,
            edits_redacted=False,
            timeout_ms=None,
            on_timeout="deny",
            limited=(),
            trace=trace,
        )
    if asks and decision.effect != "deny":
        requirements = tuple(
            Requirement(rule=f"invariant:{r.name}", approver="default", quorum=1, satisfied=False) for r in asks
        )
        from_allow = decision.effect == "allow"
        spec = policy.approvers.get("default")
        timeout = spec.timeout_ms if spec is not None and spec.timeout_ms is not None else default_timeout_ms
        if from_allow or decision.timeout_ms is None:
            timeout_ms = timeout
        elif timeout is None:
            timeout_ms = decision.timeout_ms
        else:
            timeout_ms = min(decision.timeout_ms, timeout)
        return replace(
            decision,
            effect="ask",
            rules=ids(asks) if from_allow else (*decision.rules, *ids(asks)),
            reason=reason(asks[0]) if from_allow else decision.reason,
            requirements=tuple(
                merge_requirements(requirements if from_allow else (*decision.requirements, *requirements))
            ),
            edits=False if from_allow else decision.edits,
            edits_redacted=False if from_allow else decision.edits_redacted,
            timeout_ms=timeout_ms,
            on_timeout="deny",
            trace=trace,
        )
    return replace(decision, trace=trace)


def merge_requirements(items: Sequence[Requirement]) -> list[Requirement]:
    """One requirement per approver: rules that route to the same approver merge (max quorum, every rule
    listed), in first-appearance order. A single review then counts toward exactly one requirement."""
    order: list[str] = []
    merged: dict[str, tuple[Requirement, list[str], int]] = {}
    for r in items:
        if r.approver not in merged:
            order.append(r.approver)
            merged[r.approver] = (r, list(requirement_rules(r)), r.quorum)
            continue
        first, rules, quorum = merged[r.approver]
        for rid in requirement_rules(r):
            if rid not in rules:
                rules.append(rid)
        merged[r.approver] = (first, rules, max(quorum, r.quorum))
    out: list[Requirement] = []
    for name in order:
        first, rules, quorum = merged[name]
        out.append(first.model_copy(update={"quorum": quorum, "rules": tuple(rules) if len(rules) > 1 else None}))
    return out


def refusal(policy_digest: str, reason: str, risk: int = 0, rules: Sequence[str] = ()) -> Decision:
    """A deny decision for refusals that happen outside the rules (store down, invalid args, no approver)."""
    return Decision(
        effect="deny", rules=tuple(rules), reason=reason, risk=risk, requirements=(), policy_digest=policy_digest
    )


__all__ = [
    "Decision",
    "Facts",
    "RuleStatus",
    "RuleTrace",
    "evaluate_policy",
    "limit_amount",
    "limit_partition",
    "match_target",
    "merge_requirements",
    "path_target",
    "refusal",
    "rule_scope_matches",
]
