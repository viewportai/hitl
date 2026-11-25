"""The pytest plugin (``pytest11`` entry point ``viewport_hitl``).

- Fixture ``approvals``: a fake scope for the test (``viewportai.hitl.testing.fake_approvals``). Every Gate keeps its
  real policy but answers through the script, a memory store and a FakeClock. Strict-mode surprises fail the test.
- Collects policy tests: ``tests:`` blocks in ``policies/*.yaml`` and ``*.test.yaml`` files next to them run as test
  items against the folder's merged policy (``pytest policies/``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

import pytest

from .policy import Policy, PolicyTest, normalize_document, run_policy_tests
from .testing import FakeApprovals, fake_approvals

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture
def approvals() -> Iterator[FakeApprovals]:
    """A fake approvals scope for this test: ``approvals.answer("deny")``,
    ``assert approvals.asked("issue_refund")``."""
    with fake_approvals() as scope:
        yield scope


def _is_test_yaml(path: Path) -> bool:
    return path.name.endswith((".test.yaml", ".test.yml"))


def pytest_collect_file(parent: pytest.Collector, file_path: Path) -> pytest.Collector | None:
    if file_path.suffix not in (".yaml", ".yml"):
        return None
    in_policies = any(p.name == "policies" for p in file_path.parents)
    if not in_policies:
        return None
    if _is_test_yaml(file_path) or "tests:" in file_path.read_text("utf-8"):
        out: pytest.Collector = PolicyTestFile.from_parent(parent, path=file_path)  # pyright: ignore[reportUnknownMemberType]
        return out
    return None


class PolicyTestFile(pytest.File):
    """One policy file's ``tests:`` block, or one ``*.test.yaml``."""

    def collect(self) -> Iterator[pytest.Item]:
        from viewportai.core.yaml import load_yaml

        folder = self.path.parent
        policy = Policy.load(folder)
        tests: list[PolicyTest]
        if _is_test_yaml(self.path):
            doc = load_yaml(self.path.read_text("utf-8"), file=str(self.path))
            value: Any = doc.value
            raw: object = {"tests": cast("object", value)} if isinstance(value, list) else cast("object", value)
            tests = list(normalize_document(raw, file=str(self.path)).tests)
        else:
            tests = [t for t in policy.tests if t.source is not None and t.source.file == str(self.path)]
        for i, t in enumerate(tests):
            name = t.name or f"{t.action.get('tool')} -> {t.expect.effect} (#{i + 1})"
            item: pytest.Item = PolicyTestItem.from_parent(self, name=name, policy=policy, test=t)  # pyright: ignore[reportUnknownMemberType]
            yield item


class PolicyTestFailure(Exception):
    pass


class PolicyTestItem(pytest.Item):
    def __init__(self, *, policy: Policy, test: PolicyTest, **kwargs: Any) -> None:  # noqa: ANN401 - pytest's
        super().__init__(**kwargs)  # pyright: ignore[reportUnknownMemberType]
        self.policy = policy
        self.test = test

    def runtest(self) -> None:
        result = run_policy_tests(self.policy, [self.test])[0]
        if not result.passed:
            raise PolicyTestFailure("\n".join(result.failures))

    def repr_failure(self, excinfo: pytest.ExceptionInfo[BaseException], style: Any = None) -> str:  # noqa: ANN401
        if isinstance(excinfo.value, PolicyTestFailure):
            where = f"{self.test.source.file}:{self.test.source.line}" if self.test.source else str(self.path)
            return f"policy test failed ({where}):\n  {excinfo.value}"
        return str(super().repr_failure(excinfo))

    def reportinfo(self) -> tuple[Path, int | None, str]:
        line = self.test.source.line if self.test.source and self.test.source.line else None
        return self.path, (line - 1) if line else None, f"policy test: {self.name}"
