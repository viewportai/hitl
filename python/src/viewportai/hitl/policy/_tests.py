"""Run ``tests:`` blocks and ``*.test.yaml`` documents against a policy with the pure engine (DESIGN 3.7)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ._evaluate import Facts

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .._types import Effect
    from ._normalize import PolicyExpect, PolicyTest
    from ._policy import Policy


@dataclass(frozen=True, slots=True)
class PolicyTestResult:
    name: str
    passed: bool
    expected: PolicyExpect
    effect: Effect
    rules: tuple[str, ...]
    approvers: tuple[str, ...]
    failures: tuple[str, ...]
    """Why it failed, one line per difference."""
    file: str | None = None
    line: int | None = None


def _same(a: Sequence[str], b: Sequence[str]) -> bool:
    return sorted(a) == sorted(b)


def run_policy_tests(policy: Policy, tests: Sequence[PolicyTest] | None = None) -> list[PolicyTestResult]:
    """Evaluate each test's action with its facts and compare effect, rules and approvers."""
    out: list[PolicyTestResult] = []
    for i, t in enumerate(policy.tests if tests is None else tests):
        d = policy.evaluate(t.action, Facts.of(t.facts))
        approvers = tuple(dict.fromkeys(r.approver for r in d.requirements))
        failures: list[str] = []
        if d.effect != t.expect.effect:
            failures.append(f"effect: expected {t.expect.effect}, got {d.effect}")
        if t.expect.rules is not None and not _same(t.expect.rules, d.rules):
            failures.append(f"rules: expected [{', '.join(t.expect.rules)}], got [{', '.join(d.rules)}]")
        if t.expect.approvers is not None and not _same(t.expect.approvers, approvers):
            failures.append(f"approvers: expected [{', '.join(t.expect.approvers)}], got [{', '.join(approvers)}]")
        out.append(
            PolicyTestResult(
                name=t.name or f"{t.action.get('tool')} -> {t.expect.effect} (#{i + 1})",
                passed=not failures,
                expected=t.expect,
                effect=d.effect,
                rules=d.rules,
                approvers=approvers,
                failures=tuple(failures),
                file=t.source.file if t.source else None,
                line=t.source.line if t.source else None,
            )
        )
    return out


__all__ = ["PolicyTestResult", "run_policy_tests"]
