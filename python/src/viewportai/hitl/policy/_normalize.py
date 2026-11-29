"""Policy documents (``hitl/policy/v1``): validation, sugar (tool patterns, shorthand), merging and the policy digest.
The twin of ``ts/src/policy/normalize.ts``; issue paths and codes are pinned by ``spec/conformance/policy-invalid``."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Literal, cast

from viewportai.core import (
    MATCHER_OPERATORS,
    CompiledMatcher,
    MatcherOperator,
    SpecError,
    SpecIssue,
    compile_matcher,
    format_path,
    jcs,
    jcs_digest,
    parse_duration,
    parse_path,
)

from .._errors import PolicyError
from ..invariants._compiled import CompiledInvariant, parse_invariants
from ..redact_declared import check_secret_path

if TYPE_CHECKING:
    from .._types import Effect, OnTimeout

POLICY_OPERATORS: Final[tuple[MatcherOperator, ...]] = tuple(o for o in MATCHER_OPERATORS if o != "judge")
"""Every core operator except ``judge``: policy evaluation is deterministic and offline."""

POLICY_PARSE_JSON_STRINGS: Final = False
"""HITL never reads a string as JSON: a string arg is a string, so a model cannot pass
``'{"amount": 5}'`` to satisfy an object condition. Fixed for every policy, so the policy digest (over the authored
documents) does not need to carry it: changing it is a HITL release, not a policy edit."""

EFFECTS: Final[tuple[Effect, ...]] = ("allow", "ask", "deny")
_RANK: Final[Mapping[str, int]] = {"allow": 0, "ask": 1, "deny": 2}

_TOP_KEYS: Final = (
    "$schema",
    "version",
    "default",
    "approvers",
    "risk",
    "rules",
    "invariants",
    "secrets",
    "tests",
)
_RULE_KEYS: Final = (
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
)
_ASK_ONLY: Final = ("approver", "quorum", "timeout", "on_timeout", "edits", "grants")
_APPROVER_KEYS: Final = ("channel", "to", "members", "quorum", "timeout", "on_timeout", "self_approval", "escalate")
_LIMIT_KEYS: Final = ("max", "per", "sum", "by", "unit")
_TEST_KEYS: Final = ("name", "action", "facts", "expect")
_NAME: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:*?\[\]!-]*")
_GLOB_CHARS: Final = re.compile(r"[*?\[]")

Path = Sequence[str | int]
Locate = Callable[[Path], "tuple[int, int] | None"]


def effect_rank(effect: str) -> int:
    return _RANK[effect]


def most_restrictive(a: Effect, b: Effect) -> Effect:
    return a if _RANK[a] >= _RANK[b] else b


@dataclass(frozen=True, slots=True)
class Source:
    """Where a rule, approver or test was written."""

    file: str | None = None
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True, slots=True)
class ApproverSpec:
    """A named approver from YAML ``approvers:``."""

    name: str
    channel: str
    to: str | None = None
    members: tuple[str, ...] | None = None
    quorum: int | None = None
    timeout_ms: int | None = None
    on_timeout: OnTimeout | None = None
    self_approval: bool | None = None
    escalate: str | None = None
    source: Source | None = field(default=None, compare=False)
    permission: str | None = None
    """``members: { permission }``: the host reviewer decides who may answer, given this permission."""

    def digest_doc(self) -> dict[str, object]:
        """The approver as the policy digest covers it (key names shared with TypeScript)."""
        doc: dict[str, object] = {"name": self.name, "channel": self.channel}
        for key, value in (
            ("to", self.to),
            ("members", list(self.members) if self.members is not None else None),
            ("quorum", self.quorum),
            ("timeoutMs", self.timeout_ms),
            ("onTimeout", self.on_timeout),
            ("selfApproval", self.self_approval),
            ("escalate", self.escalate),
            ("permission", self.permission),
        ):
            if value is not None:
                doc[key] = value
        return doc


@dataclass(frozen=True, slots=True)
class LimitSpec:
    """``limit: { max, per, sum?, by?, unit? }``."""

    max: float
    per_ms: int
    per: str
    sum: str | None = None
    by: str | None = None
    unit: Literal["usd", "count", "units"] | None = None


@dataclass(frozen=True, slots=True, eq=False)
class Rule:
    """One normalized rule. ``doc`` is the authored form the policy digest covers."""

    id: str
    effect: Effect
    tools: tuple[str, ...]
    tool_matcher: CompiledMatcher
    when: CompiledMatcher | None
    unless: CompiledMatcher | None
    limit: LimitSpec | None
    reason: str | None
    approvers: tuple[str, ...]
    quorum: int | None
    timeout_ms: int | None
    on_timeout: OnTimeout | None
    edits: bool
    tenant: str | None
    source: Source | None
    doc: Mapping[str, object]
    edits_redacted: bool = False
    """``edits: redacted``: edits stay allowed even when the request's args were redacted."""
    grants: bool = True
    """``grants: false``: approvals for this rule are never remembered and grants never satisfy it."""


@dataclass(frozen=True, slots=True)
class PolicyExpect:
    effect: Effect
    rules: tuple[str, ...] | None = None
    approvers: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True)
class PolicyTest:
    """One ``tests:`` entry (or one test in a ``*.test.yaml`` file)."""

    action: Mapping[str, Any]
    expect: PolicyExpect
    name: str | None = None
    facts: Mapping[str, Any] | None = None
    source: Source | None = None


@dataclass(frozen=True, slots=True)
class SecretDeclaration:
    """One ``secrets:`` entry: tool patterns (rule pattern sugar) and the JSONPaths they declare secret."""

    tools: tuple[str, ...]
    tool_matcher: CompiledMatcher
    paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PolicyDocument:
    """One validated document, before merging."""

    rules: tuple[Rule, ...]
    approvers: tuple[ApproverSpec, ...]
    risk: tuple[str, ...]
    tests: tuple[PolicyTest, ...]
    default: Effect | None = None
    file: str | None = None
    invariants: tuple[CompiledInvariant, ...] = ()
    """``invariant/v1`` documents enforced before each action (tenant overlays may add them too)."""
    secrets: tuple[SecretDeclaration, ...] = ()
    """Declared secrets: tool patterns to JSONPaths over the Action document (always masked)."""


@dataclass(frozen=True, slots=True)
class MergedPolicy:
    default: Effect
    rules: tuple[Rule, ...]
    approvers: Mapping[str, ApproverSpec]
    risk: tuple[str, ...]
    tests: tuple[PolicyTest, ...]
    digest: str
    bound_paths: tuple[str, ...]
    """Context and actor paths that any rule reads; they become part of the action digest."""
    files: tuple[str, ...]
    invariants: tuple[CompiledInvariant, ...] = ()
    secrets: tuple[SecretDeclaration, ...] = ()
    """Declared secrets from every document (union)."""


# ---------------------------------------------------------------- helpers


def _is_list(v: object) -> bool:
    return isinstance(v, list | tuple)


def _is_number(v: object) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)


def _is_int(v: object) -> bool:
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return True
    return isinstance(v, float) and math.isfinite(v) and v.is_integer()


def _js(v: object) -> str:
    """``JSON.stringify`` for the scalars that show up in messages."""
    import json

    try:
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return repr(v)


def _edit_distance(a: str, b: str) -> int:
    dp = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        prev = dp[0]
        dp[0] = i
        for j in range(1, len(b) + 1):
            tmp = dp[j]
            dp[j] = min(dp[j] + 1, dp[j - 1] + 1, prev + (0 if a[i - 1] == b[j - 1] else 1))
            prev = tmp
    return dp[len(b)]


def suggest(word: str, candidates: Iterable[str]) -> str | None:
    """The closest candidate within edit distance 2 (first wins on ties)."""
    best: str | None = None
    best_d = 3
    for c in candidates:
        d = _edit_distance(word, c)
        if d < best_d:
            best_d = d
            best = c
    return best


class _Issues:
    def __init__(self, file: str | None, locate: Locate | None) -> None:
        self.file = file
        self.locate = locate
        self.list: list[SpecIssue] = []

    def add(self, path: Path, code: str, message: str, suggestion: str | None = None) -> None:
        pos = self.locate(path) if self.locate else None
        self.list.append(
            SpecIssue(
                path=format_path(path),
                code=code,
                message=message,
                suggestion=suggestion,
                file=self.file,
                line=pos[0] if pos else None,
                column=pos[1] if pos else None,
            )
        )

    def source(self, path: Path) -> Source | None:
        pos = self.locate(path) if self.locate else None
        if pos is None and self.file is None:
            return None
        return Source(file=self.file, line=pos[0] if pos else None, column=pos[1] if pos else None)


def _check_keys(issues: _Issues, obj: Mapping[str, object], allowed: Sequence[str], path: Path) -> None:
    for key in obj:
        if key not in allowed:
            s = suggest(key, allowed)
            issues.add([*path, key], "unknown_key", "unknown key", s)


def _is_effect(v: object) -> bool:
    return isinstance(v, str) and v in EFFECTS


def is_shorthand(value: object) -> bool:
    """A non-empty mapping whose values are all bare effect strings (and no key is a top-level policy key)."""
    if not isinstance(value, Mapping) or not value:
        return False
    m = cast("Mapping[object, object]", value)
    return all(_is_effect(v) and k not in _TOP_KEYS for k, v in m.items())


def tool_pattern_matcher(patterns: Sequence[str]) -> object:
    """Tool patterns as core matcher specs: a glob when the pattern has glob characters, else equality."""

    def one(p: str) -> object:
        return {"glob": p} if _GLOB_CHARS.search(p) else {"equals": p}

    return one(patterns[0]) if len(patterns) == 1 else {"any_of": [one(p) for p in patterns]}


_OPERATOR_LOOKALIKES: Final[Mapping[str, str]] = {
    "greater": "gt",
    "greaterthan": "gt",
    "morethan": "gt",
    "above": "gt",
    "ge": "gte",
    "greaterorequal": "gte",
    "atleast": "gte",
    "less": "lt",
    "lesser": "lt",
    "lessthan": "lt",
    "below": "lt",
    "le": "lte",
    "lessorequal": "lte",
    "atmost": "lte",
    "eq": "equals",
    "equal": "equals",
    "ne": "not",
    "neq": "not",
    "notequal": "not",
    "notequals": "not",
    "matches": "regex",
    "like": "glob",
    "greaterthanorequal": "gte",
    "greaterthanorequalto": "gte",
    "lessthanorequal": "lte",
    "lessthanorequalto": "lte",
    "gtr": "gt",
    "great": "gt",
    "over": "gt",
    "under": "lt",
    "lessthen": "lt",
    "oneof": "any_of",
    "equalto": "equals",
    "isnot": "not",
    "notequalto": "not",
    "exceeds": "gt",
    "bigger": "gt",
    "larger": "gt",
    "nin": "not",
    "notin": "not",
    "regexp": "regex",
    "between": "all_of",
    "includes": "contains",
}
"""Operator names from other languages that core does not know. Written as a field-pattern key with a scalar or list
value (``{ amount: { greater: 5 } }``), the condition would compare ``amount`` to an object and stay indeterminate for
every call: a policy that loads fine and then denies everything. Such a key is a load error with the right operator. A
field that is really named like this is matched with ``{ fields: { greater: ... } }``, whose keys are never checked.
Comparison and equality words only: common field names (in, min, max, maximum, enum, type) are never rejected; used
by mistake they stay indeterminate at run time (an allow never applies) with a did-you-mean reason."""

_MATCHER_OPERANDS: Final = frozenset({"any_of", "all_of", "not", "len"})
"""Operators whose operand is itself a matcher (or a list of them)."""

_LOOKALIKE_KEY: Final = re.compile(r"[_\s-]")


def _scalar_or_list(v: object) -> bool:
    return v is None or isinstance(v, (str, int, float, bool, list))


def _lookalike_operators(issues: _Issues, spec: object, path: Path) -> None:
    if isinstance(spec, list):
        for i, v in enumerate(cast("list[object]", spec)):
            _lookalike_operators(issues, v, [*path, i])
        return
    if not isinstance(spec, Mapping):
        return
    obj = cast("Mapping[str, object]", spec)
    ops = [name for name in obj if name in _OPS]
    if ops:
        for name in ops:
            operand = obj[name]
            if name in _MATCHER_OPERANDS:
                _lookalike_operators(issues, operand, [*path, name])
            elif name == "jsonpath" and isinstance(operand, Mapping):
                for jp, m in cast("Mapping[str, object]", operand).items():
                    _lookalike_operators(issues, m, [*path, name, jp])
            elif name == "fields" and isinstance(operand, Mapping):
                for f, fv in cast("Mapping[str, object]", operand).items():
                    _lookalike_operators(issues, fv, [*path, name, f])
        return
    for k, v in obj.items():
        op = _OPERATOR_LOOKALIKES.get(_LOOKALIKE_KEY.sub("", str(k).lower()))
        if op is not None and _scalar_or_list(v):
            shown = json.dumps(v, separators=(",", ":"), ensure_ascii=False)
            issues.add(
                [*path, k],
                "unknown_operator",
                f'"{k}" is not an operator, so this condition could never be decided: write {{ {op}: {shown} }}, '
                f"or use fields: {{ {k}: ... }} if this is a real field",
                op,
            )
            continue
        _lookalike_operators(issues, v, [*path, k])


def _compile_condition(issues: _Issues, spec: object, path: Path, file: str | None) -> CompiledMatcher | None:
    before = len(issues.list)
    _lookalike_operators(issues, spec, path)
    if len(issues.list) > before:
        return None
    try:
        return compile_matcher(
            spec,
            at=format_path(path),
            file=file,
            operators=POLICY_OPERATORS,
            parse_json_strings=POLICY_PARSE_JSON_STRINGS,
        )
    except SpecError as e:
        pos = issues.source(path)
        for i in e.issues:
            if i.line is None and pos is not None and pos.line:
                issues.list.append(i.with_location(file=i.file, line=pos.line, column=pos.column))
            else:
                issues.list.append(i)
        return None


def _duration(issues: _Issues, v: object, path: Path) -> int | None:
    try:
        return parse_duration(cast("str", v))
    except (SpecError, TypeError):
        issues.add(path, "duration_invalid", f"expected a duration like 30s, 15m, 4h or 7d, got {_js(v)}")
        return None


def _json_path(issues: _Issues, v: object, path: Path) -> str | None:
    if not isinstance(v, str) or not v.startswith("$"):
        issues.add(path, "path_invalid", f"expected a JSONPath starting with $, got {_js(v)}")
        return None
    try:
        parse_path(v)
    except SpecError as e:
        issues.add(path, "path_invalid", e.issues[0].message if e.issues else str(e))
        return None
    return v


def _string_list(issues: _Issues, v: object, path: Path, what: str) -> tuple[str, ...] | None:
    items: object = [v] if isinstance(v, str) else v
    if not _is_list(items) or not items or not all(isinstance(x, str) and x for x in cast("Sequence[object]", items)):
        issues.add(path, "type", f"expected {what}: a non-empty string or a non-empty list of strings")
        return None
    return tuple(cast("Sequence[str]", items))


def _positive_int(issues: _Issues, v: object, path: Path) -> int | None:
    if not _is_int(v) or cast("float", v) < 1:
        issues.add(path, "type", f"expected an integer >= 1, got {_js(v)}")
        return None
    return int(cast("float", v))


def _on_timeout(issues: _Issues, v: object, path: Path) -> OnTimeout | None:
    if v not in ("deny", "allow"):
        issues.add(path, "enum", f'expected "deny" or "allow", got {_js(v)}')
        return None
    return "deny" if v == "deny" else "allow"


# ---------------------------------------------------------------- documents


def _normalize_rule(issues: _Issues, rid: str, raw: object, file: str | None, tenant: str | None) -> Rule | None:
    path: list[str | int] = ["rules", rid]
    if not _NAME.fullmatch(rid):
        issues.add(
            path,
            "name_invalid",
            "rule ids start with a letter, digit or _ and use letters, digits and _ . : - * ? [ ] !",
        )
    if _is_effect(raw):
        raw = {cast("str", raw): rid}
    if not isinstance(raw, Mapping):
        issues.add(path, "type", "expected a rule (a mapping with allow, ask or deny) or an effect string")
        return None
    r = cast("Mapping[str, object]", raw)
    _check_keys(issues, r, _RULE_KEYS, path)
    effects: list[Effect] = [e for e in EFFECTS if e in r]
    if len(effects) != 1:
        if not effects:
            issues.add(
                path,
                "effect_missing",
                "a rule needs exactly one of allow, ask or deny, naming the tools it applies to",
            )
        else:
            issues.add(path, "effect_ambiguous", f"a rule has exactly one effect; found {' and '.join(effects)}")
        return None
    effect = effects[0]
    if tenant is not None and effect == "allow":
        issues.add(
            [*path, "allow"],
            "overlay_allow",
            "tenant overlays can tighten the base policy but never loosen it: use ask or deny",
        )
    tools = _string_list(issues, r[effect], [*path, effect], "a tool name, glob or list")
    if effect != "ask":
        for k in _ASK_ONLY:
            if k in r:
                issues.add([*path, k], "ask_only", f'"{k}" only applies to ask rules')
    when = None if "when" not in r else _compile_condition(issues, r["when"], [*path, "when"], file)
    unless = None if "unless" not in r else _compile_condition(issues, r["unless"], [*path, "unless"], file)
    limit: LimitSpec | None = None
    if "limit" in r:
        lraw = r["limit"]
        lp = [*path, "limit"]
        if not isinstance(lraw, Mapping):
            issues.add(lp, "type", "expected a mapping { max, per, sum?, by? }")
        else:
            lm = cast("Mapping[str, object]", lraw)
            _check_keys(issues, lm, _LIMIT_KEYS, lp)
            mx = lm.get("max")
            if not _is_number(mx) or not math.isfinite(cast("float", mx)) or cast("float", mx) < 0:
                issues.add([*lp, "max"], "type", "expected a number >= 0")
            per_ms = None if "per" not in lm else _duration(issues, lm["per"], [*lp, "per"])
            if "per" not in lm:
                issues.add([*lp, "per"], "required", "missing required key")
            lsum = None if "sum" not in lm else _json_path(issues, lm["sum"], [*lp, "sum"])
            lby = None if "by" not in lm else _json_path(issues, lm["by"], [*lp, "by"])
            unit = lm.get("unit")
            if "unit" in lm and unit not in ("usd", "count", "units"):
                issues.add([*lp, "unit"], "enum", 'expected "usd", "count" or "units"')
            if _is_number(mx) and per_ms is not None:
                limit = LimitSpec(
                    max=cast("float", mx),
                    per_ms=per_ms,
                    per=cast("str", lm["per"]),
                    sum=lsum,
                    by=lby,
                    unit=unit if unit in ("usd", "count", "units") else None,
                )
    if "reason" in r and not isinstance(r["reason"], str):
        issues.add([*path, "reason"], "type", "expected a string")
    approvers: tuple[str, ...] = ()
    if "approver" in r:
        approvers = _string_list(issues, r["approver"], [*path, "approver"], "an approver name") or ()
    quorum = None if "quorum" not in r else _positive_int(issues, r["quorum"], [*path, "quorum"])
    timeout_ms = None if "timeout" not in r else _duration(issues, r["timeout"], [*path, "timeout"])
    ot = None if "on_timeout" not in r else _on_timeout(issues, r["on_timeout"], [*path, "on_timeout"])
    if tenant is not None and ot == "allow":
        issues.add(
            [*path, "on_timeout"],
            "overlay_on_timeout_allow",
            "tenant overlays can tighten the base policy but never loosen it: on_timeout: allow is not allowed here",
        )
    if "grants" in r and not isinstance(r["grants"], bool):
        issues.add([*path, "grants"], "type", "expected true or false")
    if "edits" in r and not isinstance(r["edits"], bool) and r["edits"] != "redacted":
        issues.add([*path, "edits"], "type", "expected true, false or redacted")
    if tools is None:
        return None
    doc: dict[str, object] = {effect: tools[0] if len(tools) == 1 else list(tools)}
    for k in _RULE_KEYS:
        if k != effect and k in r:
            doc[k] = r[k]
    if tenant is not None:
        doc["tenant"] = tenant
    reason = r.get("reason")
    return Rule(
        id=rid,
        effect=effect,
        tools=tools,
        tool_matcher=compile_matcher(
            tool_pattern_matcher(tools), operators=POLICY_OPERATORS, parse_json_strings=POLICY_PARSE_JSON_STRINGS
        ),
        when=when,
        unless=unless,
        limit=limit,
        reason=reason if isinstance(reason, str) else None,
        approvers=(approvers or ("default",)) if effect == "ask" else (),
        quorum=quorum,
        timeout_ms=timeout_ms,
        on_timeout=ot,
        edits=r.get("edits") is True or r.get("edits") == "redacted",
        edits_redacted=r.get("edits") == "redacted",
        grants=r.get("grants") is not False,
        tenant=tenant,
        source=issues.source(path),
        doc=doc,
    )


def _normalize_approver(issues: _Issues, name: str, raw: object) -> ApproverSpec | None:
    path: list[str | int] = ["approvers", name]
    if not _NAME.fullmatch(name):
        issues.add(
            path,
            "name_invalid",
            "approver names start with a letter, digit or _ and use letters, digits and _ . : - * ? [ ] !",
        )
    if not isinstance(raw, Mapping):
        issues.add(path, "type", "expected a mapping { channel, to?, members?, quorum?, timeout? }")
        return None
    a = cast("Mapping[str, object]", raw)
    _check_keys(issues, a, _APPROVER_KEYS, path)
    channel = a.get("channel")
    if not isinstance(channel, str) or not channel:
        issues.add([*path, "channel"], "required" if channel is None else "type", "expected a channel name")
        return None
    to = a.get("to")
    if "to" in a:
        if not isinstance(to, str):
            issues.add([*path, "to"], "type", "expected a string")
        elif to.startswith("$"):
            _json_path(issues, to, [*path, "to"])
    members: tuple[str, ...] | None = None
    permission: str | None = None
    if isinstance(a.get("members"), Mapping):
        mm = cast("Mapping[str, object]", a["members"])
        _check_keys(issues, mm, ("permission",), [*path, "members"])
        perm = mm.get("permission")
        if not isinstance(perm, str) or not perm:
            issues.add([*path, "members", "permission"], "type", "expected a permission name the host reviewer checks")
        else:
            permission = perm
    elif "members" in a:
        m = a["members"]
        if not _is_list(m) or not all(isinstance(x, str) and ":" in x for x in cast("Sequence[object]", m)):
            issues.add(
                [*path, "members"], "type", 'expected a list of identities like "slack:U01ABC" or { permission }'
            )
        else:
            members = tuple(cast("Sequence[str]", m))
    quorum = None if "quorum" not in a else _positive_int(issues, a["quorum"], [*path, "quorum"])
    timeout_ms = None if "timeout" not in a else _duration(issues, a["timeout"], [*path, "timeout"])
    ot = None if "on_timeout" not in a else _on_timeout(issues, a["on_timeout"], [*path, "on_timeout"])
    sa = a.get("self_approval")
    if "self_approval" in a and not isinstance(sa, bool):
        issues.add([*path, "self_approval"], "type", "expected a boolean")
    esc = a.get("escalate")
    if "escalate" in a and not isinstance(esc, str):
        issues.add([*path, "escalate"], "type", "expected an approver name")
    return ApproverSpec(
        name=name,
        channel=channel,
        to=to if isinstance(to, str) else None,
        members=members,
        quorum=quorum,
        timeout_ms=timeout_ms,
        on_timeout=ot,
        self_approval=sa if isinstance(sa, bool) else None,
        escalate=esc if isinstance(esc, str) else None,
        source=issues.source(path),
        permission=permission,
    )


def _normalize_test(issues: _Issues, raw: object, i: int) -> PolicyTest | None:
    path: list[str | int] = ["tests", i]
    if not isinstance(raw, Mapping):
        issues.add(path, "type", "expected a mapping { action, expect }")
        return None
    t = cast("Mapping[str, object]", raw)
    _check_keys(issues, t, _TEST_KEYS, path)
    action = t.get("action")
    if not isinstance(action, Mapping) or not isinstance(cast("Mapping[str, object]", action).get("tool"), str):
        issues.add([*path, "action"], "type", "expected an action with at least a tool name")
        return None
    exp = t.get("expect")
    expect: PolicyExpect
    if _is_effect(exp):
        expect = PolicyExpect(effect=cast("Effect", exp))
    elif isinstance(exp, Mapping) and _is_effect(cast("Mapping[str, object]", exp).get("effect")):
        e = cast("Mapping[str, object]", exp)
        _check_keys(issues, e, ("effect", "rules", "approvers"), [*path, "expect"])
        rules = e.get("rules")
        apps = e.get("approvers")
        expect = PolicyExpect(
            effect=cast("Effect", e["effect"]),
            rules=tuple(cast("Sequence[str]", rules)) if _is_list(rules) else None,
            approvers=tuple(cast("Sequence[str]", apps)) if _is_list(apps) else None,
        )
    else:
        issues.add([*path, "expect"], "type", "expected allow, ask, deny or { effect, rules?, approvers? }")
        return None
    facts = t.get("facts")
    if "facts" in t and not isinstance(facts, Mapping):
        issues.add([*path, "facts"], "type", "expected a mapping")
    name = t.get("name")
    return PolicyTest(
        action=cast("Mapping[str, Any]", action),
        expect=expect,
        name=name if isinstance(name, str) else None,
        facts=cast("Mapping[str, Any]", facts) if isinstance(facts, Mapping) else None,
        source=issues.source(path),
    )


def normalize_document(
    raw: object, *, file: str | None = None, tenant: str | None = None, locate: Locate | None = None
) -> PolicyDocument:
    """Validate and normalize one authored policy document. Raises ``PolicyError`` with every issue found."""
    issues = _Issues(file, locate)
    if is_shorthand(raw):
        raw = {"rules": raw}
    if not isinstance(raw, Mapping):
        issues.add(
            [], "type", "expected a policy: a mapping with rules, or a mapping of tool pattern to allow/ask/deny"
        )
        raise PolicyError(issues.list, file)
    d = cast("Mapping[str, object]", raw)
    _check_keys(issues, d, _TOP_KEYS, [])
    if "version" in d and not (_is_int(d["version"]) and d["version"] == 1):
        issues.add(["version"], "version", "only version 1 is supported")
    if "default" in d and not _is_effect(d["default"]):
        issues.add(["default"], "enum", "expected allow, ask or deny")
    if tenant is not None and "default" in d:
        issues.add(["default"], "overlay_default", "tenant overlays add rules; the default comes from the base policy")
    approvers: list[ApproverSpec] = []
    if "approvers" in d:
        if not isinstance(d["approvers"], Mapping):
            issues.add(["approvers"], "type", "expected a mapping of approver name to settings")
        else:
            for name, a in cast("Mapping[str, object]", d["approvers"]).items():
                spec = _normalize_approver(issues, name, a)
                if spec and tenant is not None and spec.on_timeout == "allow":
                    issues.add(
                        ["approvers", name, "on_timeout"],
                        "overlay_on_timeout_allow",
                        "tenant overlays can tighten the base policy but never loosen it: on_timeout: allow is not "
                        "allowed here",
                    )
                if spec:
                    approvers.append(spec)
    risk: list[str] = []
    if "risk" in d:
        rv = d["risk"]
        if not _is_list(rv) or not all(isinstance(x, str) for x in cast("Sequence[object]", rv)):
            issues.add(["risk"], "type", "expected a list of scorer names registered in code")
        else:
            risk.extend(cast("Sequence[str]", rv))
    rules: list[Rule] = []
    if "rules" in d:
        if not isinstance(d["rules"], Mapping):
            issues.add(["rules"], "type", "expected a mapping of rule id to rule")
        else:
            for rid, rr in cast("Mapping[str, object]", d["rules"]).items():
                rule = _normalize_rule(issues, rid, rr, file, tenant)
                if rule:
                    rules.append(rule)
    tests: list[PolicyTest] = []
    if "tests" in d:
        if not _is_list(d["tests"]):
            issues.add(["tests"], "type", "expected a list")
        else:
            for i, t in enumerate(cast("Sequence[object]", d["tests"])):
                test = _normalize_test(issues, t, i)
                if test:
                    tests.append(test)
    invariants: list[CompiledInvariant] = []
    if "invariants" in d:
        try:
            invariants = parse_invariants(d["invariants"], file=file, at=["invariants"], locate=locate)
            for i, inv in enumerate(invariants):
                if inv.kind == "followed_by":
                    issues.add(
                        ["invariants", i, "followed_by"],
                        "invariant_not_enforceable",
                        "followed_by needs the rest of the run; HITL enforces before each action. "
                        "Check it with Viewport Evals",
                    )
            if tenant is not None:
                invariants = [inv.for_tenant(tenant) for inv in invariants]
        except SpecError as e:
            issues.list.extend(e.issues)
    secrets: list[SecretDeclaration] = []
    if "secrets" in d:
        sv = d["secrets"]
        if not isinstance(sv, Mapping):
            issues.add(["secrets"], "type", "expected a mapping of tool pattern to JSONPaths")
        else:
            for pattern, v in cast("Mapping[str, object]", sv).items():
                lst: object = [v] if isinstance(v, str) else v
                if (
                    not _is_list(lst)
                    or not cast("Sequence[object]", lst)
                    or not all(isinstance(x, str) for x in cast("Sequence[object]", lst))
                ):
                    issues.add(
                        ["secrets", pattern], "type", "expected a JSONPath or a list of them, e.g. $.args.card.number"
                    )
                    continue
                paths: list[str] = []
                for i, path in enumerate(cast("Sequence[str]", lst)):
                    at: list[str | int] = ["secrets", pattern] if isinstance(v, str) else ["secrets", pattern, i]
                    if not path.startswith("$"):
                        issues.add(
                            at,
                            "path_invalid",
                            f"expected a JSONPath over the action, e.g. $.args.cvv, got {json.dumps(path)}",
                        )
                        continue
                    try:
                        check_secret_path(path)
                        paths.append(path)
                    except SpecError as e:
                        issues.add(at, "path_invalid", e.issues[0].message if e.issues else str(e))
                secrets.append(
                    SecretDeclaration(
                        tools=(pattern,),
                        tool_matcher=compile_matcher(
                            tool_pattern_matcher([pattern]),
                            operators=POLICY_OPERATORS,
                            parse_json_strings=POLICY_PARSE_JSON_STRINGS,
                        ),
                        paths=tuple(paths),
                    )
                )
    if issues.list:
        raise PolicyError(issues.list, file)
    default = d.get("default")
    return PolicyDocument(
        rules=tuple(rules),
        approvers=tuple(approvers),
        risk=tuple(risk),
        tests=tuple(tests),
        default=cast("Effect", default) if _is_effect(default) else None,
        file=file,
        invariants=tuple(invariants),
        secrets=tuple(secrets),
    )


def _issue_at(path: str, code: str, message: str, source: Source | None, suggestion: str | None = None) -> SpecIssue:
    return SpecIssue(
        path=path,
        code=code,
        message=message,
        suggestion=suggestion,
        file=source.file if source else None,
        line=source.line if source else None,
        column=source.column if source else None,
    )


def merge_documents(
    docs: Sequence[PolicyDocument],
    *,
    default: Effect | None = None,
    known_approvers: Iterable[str] = (),
    known_scorers: Iterable[str] | None = None,
) -> MergedPolicy:
    """Union of rules and approvers (duplicates are errors), most restrictive default, policy digest."""
    issues: list[SpecIssue] = []
    rules: list[Rule] = []
    seen_rules: dict[str, str | None] = {}
    approvers: dict[str, ApproverSpec] = {}
    risk: list[str] = []
    tests: list[PolicyTest] = []
    invariants: list[CompiledInvariant] = []
    merged_default: Effect | None = None
    for doc in docs:
        for r in doc.rules:
            if r.id in seen_rules:
                issues.append(
                    _issue_at(
                        f"rules.{r.id}",
                        "duplicate_rule",
                        f'rule id "{r.id}" is also defined in {seen_rules[r.id] or "another document"}',
                        r.source,
                    )
                )
                continue
            seen_rules[r.id] = doc.file
            rules.append(r)
        for a in doc.approvers:
            if a.name in approvers:
                issues.append(
                    _issue_at(
                        f"approvers.{a.name}", "duplicate_approver", f'approver "{a.name}" is defined twice', a.source
                    )
                )
                continue
            approvers[a.name] = a
        for s in doc.risk:
            if s not in risk:
                risk.append(s)
        tests.extend(doc.tests)
        for inv in doc.invariants:
            if any(x.name == inv.name for x in invariants):
                src = inv.source
                issues.append(
                    SpecIssue(
                        path="invariants",
                        code="duplicate_invariant",
                        message=f'invariant "{inv.name}" is defined in more than one policy file',
                        file=src[0] if src else None,
                        line=src[1] if src else None,
                        column=src[2] if src else None,
                    )
                )
                continue
            invariants.append(inv)
        if doc.default is not None:
            merged_default = doc.default if merged_default is None else most_restrictive(merged_default, doc.default)
    known = set(known_approvers)
    known.add("default")
    for r in rules:
        for name in r.approvers:
            if name not in approvers and name not in known:
                near = suggest(name, [*approvers, *known])
                issues.append(
                    _issue_at(
                        f"rules.{r.id}.approver",
                        "unknown_approver",
                        f'unknown approver "{name}". Define it under approvers: or register it in code',
                        r.source,
                        near,
                    )
                )
    for spec in approvers.values():
        if spec.escalate is not None and spec.escalate not in approvers and spec.escalate not in known:
            issues.append(
                _issue_at(
                    f"approvers.{spec.name}.escalate",
                    "unknown_approver",
                    f'unknown approver "{spec.escalate}"',
                    spec.source,
                )
            )
    if known_scorers is not None:
        scorers = set(known_scorers)
        for s in risk:
            if s not in scorers:
                issues.append(
                    SpecIssue(
                        path="risk",
                        code="unknown_scorer",
                        message=f'unknown risk scorer "{s}". Register it with gate.scorer("{s}", fn)',
                    )
                )
    if issues:
        raise PolicyError(issues)
    effective: Effect = default or merged_default or "deny"
    digest_doc: dict[str, object] = {
        "default": effective,
        "rules": {r.id: dict(r.doc) for r in rules},
        "approvers": {a.name: a.digest_doc() for a in approvers.values()},
        "risk": sorted(risk),
    }
    if invariants:
        digest_doc["invariants"] = [dict(i.doc) for i in invariants]
    secrets = [s for doc in docs for s in doc.secrets]
    if secrets:
        digest_doc["secrets"] = sorted(({"tools": list(s.tools), "paths": list(s.paths)} for s in secrets), key=jcs)
    return MergedPolicy(
        default=effective,
        rules=tuple(rules),
        approvers=dict(approvers),
        risk=tuple(risk),
        tests=tuple(tests),
        digest=jcs_digest(digest_doc),
        bound_paths=tuple(collect_bound_paths(rules)),
        files=tuple(d.file for d in docs if d.file is not None),
        invariants=tuple(invariants),
        secrets=tuple(secrets),
    )


_OPS: Final = frozenset(MATCHER_OPERATORS)
_BY_PATH: Final = re.compile(r"\$\.(context|actor)(?:\.([A-Za-z_][A-Za-z0-9_]*))?")


def _is_operator_object(v: object) -> bool:
    if not isinstance(v, Mapping):
        return False
    m = cast("Mapping[str, object]", v)
    return bool(m) and all(k in _OPS for k in m)


def collect_bound_paths(rules: Sequence[Rule]) -> list[str]:
    """The context and actor fields the policy reads. A partial pattern ``{ context: { env: ... } }`` binds
    ``context.env``; anything less structured (operators at the top, ``jsonpath``, ``any_of``) binds the whole
    object."""
    out: set[str] = set()

    def visit(spec: object) -> None:
        if not isinstance(spec, Mapping):
            return
        s = cast("Mapping[str, object]", spec)
        if _is_operator_object(s):
            if isinstance(s.get("fields"), Mapping):
                visit(s["fields"])
            else:
                out.add("context")
                out.add("actor")
            return
        for key in ("context", "actor"):
            sub = s.get(key)
            if sub is None and key not in s:
                continue
            sub_map = cast("Mapping[str, object]", sub) if isinstance(sub, Mapping) else None
            if sub_map is not None and not _is_operator_object(sub_map):
                out.update(f"{key}.{k}" for k in sub_map)
            elif sub_map is not None and isinstance(sub_map.get("fields"), Mapping):
                fields = cast("Mapping[str, object]", cast("Mapping[str, object]", sub)["fields"])
                out.update(f"{key}.{k}" for k in fields)
            else:
                out.add(key)

    for r in rules:
        visit(r.when.spec if r.when else None)
        visit(r.unless.spec if r.unless else None)
        if r.limit is not None and r.limit.by:
            m = _BY_PATH.match(r.limit.by)
            if m:
                out.add(f"{m.group(1)}.{m.group(2)}" if m.group(2) else m.group(1))
    return sorted(p for p in out if not ("." in p and p.split(".")[0] in out))


__all__ = [
    "EFFECTS",
    "POLICY_OPERATORS",
    "ApproverSpec",
    "LimitSpec",
    "MergedPolicy",
    "PolicyDocument",
    "PolicyExpect",
    "PolicyTest",
    "Rule",
    "Source",
    "collect_bound_paths",
    "effect_rank",
    "is_shorthand",
    "merge_documents",
    "most_restrictive",
    "normalize_document",
    "suggest",
    "tool_pattern_matcher",
]
