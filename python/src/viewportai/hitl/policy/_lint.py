"""``viewport-hitl check`` lint. Schema errors never get here: they are ``PolicyError`` at load."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal, cast

from viewportai.core import did_you_mean, match

if TYPE_CHECKING:
    from ._normalize import Rule
    from ._policy import Policy

_GLOB = re.compile(r"[*?\[]")
_NOT_FIELDS = ("equals", "fields", "jsonpath", "any_of", "all_of", "not", "exists", "is")


@dataclass(frozen=True, slots=True)
class LintFinding:
    level: Literal["error", "warning"]
    code: str
    path: str
    """Issue path in the policy, e.g. ``rules.large-refunds.on_timeout``."""
    message: str
    file: str | None = None
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A tool the agent has, for coverage and dead-path checks."""

    name: str
    input_schema: Mapping[str, Any] | None = None


def _unconditional(r: Rule) -> bool:
    return r.when is None and r.unless is None and r.limit is None and r.tenant is None


def _covers(d: Rule, pattern: str) -> bool:
    if not _GLOB.search(pattern):
        return d.tool_matcher.match(pattern).passed
    return any(t in ("*", pattern) for t in d.tools)


def _arg_paths(spec: object) -> list[str]:
    if not isinstance(spec, Mapping):
        return []
    args = cast("Mapping[str, object]", spec).get("args")
    if not isinstance(args, Mapping):
        return []
    return [k for k in cast("Mapping[str, object]", args) if k not in _NOT_FIELDS]


def _at(r: Rule, suffix: str = "") -> dict[str, Any]:
    s = r.source
    return {
        "path": f"rules.{r.id}{suffix}",
        "file": s.file if s else None,
        "line": s.line if s else None,
        "column": s.column if s else None,
    }


_JS_SPACE: Final = "[\\t\\n\\v\\f\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff]*"
_MODEL_ROUTED: Final = re.compile(
    rf"^\$(?:\.args(?=\Z|[.\[])|\[{_JS_SPACE}['\"]args['\"]{_JS_SPACE}\]|\.\*|\[{_JS_SPACE}\*{_JS_SPACE}\])"
)
"""A ``to:`` JSONPath that can read the args: ``$.args``, ``$['args']``, ``$["args"]``, or a wildcard in its place
(JavaScript's ``\\s`` spelled out, so both languages agree)."""


def lint_policy(
    policy: Policy,
    *,
    channels: Sequence[str] | None = None,
    code_approvers: Sequence[str] = (),
    tools: Sequence[ToolSpec] | None = None,
    channel_kinds: Mapping[str, str] | None = None,
    default_channel: str | None = None,
) -> list[LintFinding]:
    """Fail-open timeouts, allows a deny fully covers, unreachable approvers, ``default: allow``, uncovered tools and
    conditions on args no tool has."""
    from ..approval._lifecycle import identity_channel

    out: list[LintFinding] = []
    if policy.default == "allow":
        out.append(
            LintFinding(
                "warning", "default_allow", "default", "default: allow lets every unmentioned tool run; prefer deny"
            )
        )
    for a in policy.approvers.values():
        src_file = a.source.file if a.source else None
        src_line = a.source.line if a.source else None
        src_column = a.source.column if a.source else None
        # Identities are namespaced by the receiving channel's name (``<channel>:<user>``): a members entry from
        # another channel can never answer for this approver.
        for i, m in enumerate(a.members or ()):
            ch = identity_channel(m)
            if ch and ch != a.channel and not m.startswith("auto:"):
                out.append(
                    LintFinding(
                        level="error",
                        code="member_channel",
                        path=f"approvers.{a.name}.members[{i}]",
                        message=(
                            f'"{m}" answers on channel "{ch}", but approver {a.name} is on "{a.channel}": '
                            f"write {a.channel}:<user>"
                        ),
                        file=src_file,
                        line=src_line,
                        column=src_column,
                    )
                )
        if not a.members and a.permission is None:
            out.append(
                LintFinding(
                    level="warning",
                    code="open_approver",
                    path=f"approvers.{a.name}",
                    message=(
                        f'approver {a.name} has no members: anyone who can answer on "{a.channel}" counts as {a.name}'
                    ),
                    file=src_file,
                    line=src_line,
                    column=src_column,
                )
            )
        # A destination read from the args lets the model pick who is asked.
        if isinstance(a.to, str) and _MODEL_ROUTED.match(a.to):
            out.append(
                LintFinding(
                    level="warning",
                    code="model_routed_approver",
                    path=f"approvers.{a.name}.to",
                    message="approval routing reads model-written args; route from context instead",
                    file=src_file,
                    line=src_line,
                    column=src_column,
                )
            )
        kind = (channel_kinds or {}).get(a.channel) or ("webhook" if a.channel == "webhook" else None)
        if kind == "webhook" and (a.quorum or 1) > 1:
            out.append(
                LintFinding(
                    level="error",
                    code="shared_secret_quorum",
                    path=f"approvers.{a.name}.quorum",
                    message=(
                        f'quorum {a.quorum} on webhook channel "{a.channel}": one shared secret is one identity, so it '
                        f"can never supply {a.quorum} distinct approvals; use a channel that authenticates people"
                    ),
                    file=a.source.file if a.source else None,
                    line=a.source.line if a.source else None,
                    column=a.source.column if a.source else None,
                )
            )

    # A rule-level quorum routed to an approver on a webhook channel is the same impossible quorum.
    def kind_of(channel: str | None) -> str | None:
        if channel is None:
            return None
        return (channel_kinds or {}).get(channel) or ("webhook" if channel == "webhook" else None)

    for r in policy.rules:
        if r.effect != "ask" or (r.quorum or 1) <= 1:
            continue
        for name in r.approvers:
            spec = policy.approvers.get(name)
            channel = spec.channel if spec is not None else (default_channel if name == "default" else None)
            if kind_of(channel) != "webhook":
                continue
            out.append(
                LintFinding(
                    level="error",
                    code="shared_secret_quorum",
                    message=(
                        f'quorum {r.quorum} routes to approver "{name}" on webhook channel "{channel}": one shared '
                        f"secret is one identity, so it can never supply {r.quorum} distinct approvals"
                    ),
                    **_at(r, ".quorum"),
                )
            )
    denies = [r for r in policy.rules if r.effect == "deny" and _unconditional(r)]
    for r in policy.rules:
        on_timeout = r.on_timeout or next(
            (
                a.on_timeout
                for a in (policy.approvers.get(n) for n in r.approvers)
                if a is not None and a.on_timeout == "allow"
            ),
            None,
        )
        if r.effect == "ask" and on_timeout == "allow":
            out.append(
                LintFinding(
                    level="warning",
                    code="fail_open_timeout",
                    message="on_timeout: allow runs the action when nobody answers (fail open)",
                    **_at(r, ".on_timeout"),
                )
            )
        if r.effect == "allow":
            dead = [p for p in r.tools if any(_covers(d, p) for d in denies)]
            if len(dead) == len(r.tools):
                out.append(
                    LintFinding(
                        level="warning",
                        code="allow_shadowed",
                        message=f"an unconditional deny covers every tool this rule allows ({', '.join(dead)})",
                        **_at(r),
                    )
                )
        if r.effect == "ask" and channels is not None:
            for name in r.approvers:
                spec = policy.approvers.get(name)
                reachable = name in code_approvers or (
                    spec.channel in channels if spec else name == "default" and len(channels) > 0
                )
                if not reachable:
                    out.append(
                        LintFinding(
                            level="error",
                            code="approver_unreachable",
                            message=f'approver "{name}" has no configured channel; asks will be denied '
                            "(hitl.no_approver)",
                            **_at(r, ".approver"),
                        )
                    )
    for a in policy.approvers.values():
        if a.on_timeout == "allow":
            s = a.source
            out.append(
                LintFinding(
                    "warning",
                    "fail_open_timeout",
                    f"approvers.{a.name}.on_timeout",
                    "on_timeout: allow runs the action when nobody answers (fail open)",
                    s.file if s else None,
                    s.line if s else None,
                    s.column if s else None,
                )
            )
    for inv in policy.invariants:
        for w in inv.warnings:
            out.append(
                LintFinding(
                    "warning",
                    w.code,
                    w.path,
                    w.message,
                    w.file,
                    w.line,
                    (w.column or 1) if w.line is not None else None,
                )
            )
    if tools is not None:
        for t in tools:
            if not any(r.tool_matcher.match(t.name).passed for r in policy.rules):
                verdict = "denied" if policy.default == "deny" else policy.default
                out.append(
                    LintFinding(
                        "warning", "tool_uncovered", "rules", f'no rule mentions tool "{t.name}"; it is {verdict}'
                    )
                )
        for r in policy.rules:
            if r.when is None:
                continue
            for p in _arg_paths(r.when.spec):
                named = [t for t in tools if r.tool_matcher.match(t.name).passed]
                known = [t for t in named if t.input_schema and isinstance(t.input_schema.get("properties"), Mapping)]
                if known and all(
                    not match({"fields": {p: {"exists": True}}}, (t.input_schema or {}).get("properties")).passed
                    for t in known
                ):
                    # On ask and deny a misspelled field silently turns the gate off: an error. On allow a warning.
                    out.append(
                        LintFinding(
                            level="warning" if r.effect == "allow" else "error",
                            code="dead_path",
                            message=f"args.{p} is in no input schema of the tools this rule names; "
                            "the rule never applies",
                            **_at(r, ".when"),
                        )
                    )
    return out


def unknown_condition_field(policy: Policy, tool: str, schema: Mapping[str, Any] | None) -> str | None:
    """At run time, for a tool whose input schema is known and does not explicitly allow other fields: the first ask
    or deny rule for ``tool`` whose condition (``when`` or ``unless``) names an args field the schema does not have, as
    a reason. A misspelled field there makes the rule never apply, silently turning the gate off. ``None`` when every
    field is known, or the schema allows other fields or is unknown."""
    if not schema:
        return None
    extra = schema.get("additionalProperties")
    if extra is True or isinstance(extra, Mapping):
        return None
    props = schema.get("properties")
    if not isinstance(props, Mapping):
        return None
    fields = [str(k) for k in cast("Mapping[str, object]", props)]
    for r in policy.rules:
        if r.effect == "allow" or r.tool_matcher.match(tool).status == "fail":
            continue
        for cond in (r.when, r.unless):
            for p in _arg_paths(cond.spec if cond is not None else None):
                # A field-pattern key is a literal field name (not a path), compared whole, as in TS.
                if p in fields:
                    continue
                close = did_you_mean(p, fields)
                return f"rule {r.id}: args.{p} is not a field of {tool}{f'; did you mean {close}?' if close else ''}"
    return None


__all__ = ["LintFinding", "ToolSpec", "lint_policy", "unknown_condition_field"]
