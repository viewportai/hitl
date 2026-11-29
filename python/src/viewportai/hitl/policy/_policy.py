"""``Policy``: loaded, validated, merged, immutable. Evaluation is pure and synchronous."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, TypeAlias

from viewportai.core import SpecIssue
from viewportai.core.yaml import load_yaml

from .._errors import HitlError, PolicyError
from .._types import Action, Effect, as_action
from ._evaluate import Decision, Facts, apply_invariants, evaluate_policy
from ._masked import masked_for_action
from ._normalize import (
    ApproverSpec,
    MergedPolicy,
    PolicyDocument,
    PolicyTest,
    Rule,
    effect_rank,
    merge_documents,
    normalize_document,
)

if TYPE_CHECKING:
    from ..invariants._compiled import CompiledInvariant
    from ._masked import Masked
    from ._normalize import SecretDeclaration


class _Derive:
    """``Policy.evaluate(masked=...)`` omitted: derive the masked paths from the policy."""


_DERIVE: Final = _Derive()

PolicyInput: TypeAlias = "str | Path | Sequence[str | Path] | Mapping[str, Any] | Policy"
"""A path, a folder, a list of either, an inline document, shorthand, or a ``Policy``."""


def _is_yaml(name: str) -> bool:
    return name.endswith((".yaml", ".yml"))


def _is_test_file(name: str) -> bool:
    return name.endswith((".test.yaml", ".test.yml"))


def policy_files(path: str | Path) -> list[Path]:
    """Policy files to load for a path: the file itself, or every ``*.yaml`` / ``*.yml`` in a folder (not
    ``*.test.yaml``), sorted by name."""
    p = Path(path)
    if not p.exists():
        raise PolicyError([SpecIssue(path="", code="not_found", message=f"no policy at {path}", file=str(path))])
    if not p.is_dir():
        return [p]
    return [p / n for n in sorted(f.name for f in p.iterdir() if _is_yaml(f.name) and not _is_test_file(f.name))]


class Policy:
    """A loaded, validated, merged policy::

    policy = hitl.Policy.parse(text)
    policy.evaluate(hitl.Action(tool="issue_refund", args={"amount": 900})).effect   # "ask"
    """

    __slots__ = ("_merged",)

    def __init__(self, merged: MergedPolicy) -> None:
        self._merged = merged

    # ---------------------------------------------------------------- construction

    @staticmethod
    def document(text: str, file: str | None = None, tenant: str | None = None) -> PolicyDocument:
        """Parse one YAML text into a validated document (not merged)."""
        doc = load_yaml(text, file=file)

        def locate(path: Sequence[str | int]) -> tuple[int, int] | None:
            pos = doc.locate(path)
            return (pos.line, pos.column) if pos else None

        return normalize_document(doc.value, file=file, tenant=tenant, locate=locate)

    @classmethod
    def parse(
        cls,
        text: str,
        *,
        file: str | None = None,
        default: Effect | None = None,
        known_approvers: Iterable[str] = (),
        known_scorers: Iterable[str] | None = None,
    ) -> Policy:
        """Parse YAML text. Works without a filesystem."""
        return cls.from_documents(
            [cls.document(text, file)], default=default, known_approvers=known_approvers, known_scorers=known_scorers
        )

    @classmethod
    def from_object(
        cls,
        value: Mapping[str, Any],
        *,
        default: Effect | None = None,
        known_approvers: Iterable[str] = (),
        known_scorers: Iterable[str] | None = None,
    ) -> Policy:
        """An inline document or shorthand mapping (``{"lookup_*": "allow", "issue_refund": "ask"}``)."""
        return cls.from_documents(
            [normalize_document(value)], default=default, known_approvers=known_approvers, known_scorers=known_scorers
        )

    @classmethod
    def from_documents(
        cls,
        docs: Sequence[PolicyDocument],
        *,
        default: Effect | None = None,
        known_approvers: Iterable[str] = (),
        known_scorers: Iterable[str] | None = None,
    ) -> Policy:
        return cls(merge_documents(docs, default=default, known_approvers=known_approvers, known_scorers=known_scorers))

    @classmethod
    def load(
        cls,
        paths: str | Path | Sequence[str | Path],
        *,
        default: Effect | None = None,
        known_approvers: Iterable[str] = (),
        known_scorers: Iterable[str] | None = None,
    ) -> Policy:
        """Load files or folders. Folders load every ``*.yaml`` except ``*.test.yaml``, sorted by name, plus tenant
        overlays under ``<folder>/tenants/<tenant>/``."""
        roots = [paths] if isinstance(paths, str | Path) else list(paths)
        files = [f for p in roots for f in policy_files(p)]
        if not files:
            raise PolicyError(
                [
                    SpecIssue(
                        path="", code="not_found", message=f"no *.yaml policy files in {', '.join(map(str, roots))}"
                    )
                ]
            )
        docs = [cls.document(f.read_text("utf-8"), str(f)) for f in files]
        for root in roots:
            tenants = Path(root) / "tenants"
            if not Path(root).is_dir() or not tenants.is_dir():
                continue
            for tdir in sorted(tenants.iterdir(), key=lambda x: x.name):
                if not tdir.is_dir():
                    continue
                docs.extend(cls.document(f.read_text("utf-8"), str(f), tdir.name) for f in policy_files(tdir))
        return cls.from_documents(docs, default=default, known_approvers=known_approvers, known_scorers=known_scorers)

    @classmethod
    def resolve(
        cls,
        source: PolicyInput | None,
        *,
        default: Effect | None = None,
        known_approvers: Iterable[str] = (),
        known_scorers: Iterable[str] | None = None,
    ) -> Policy:
        """Resolve any accepted input. Without input, loads ``policies/`` from the working directory."""
        if isinstance(source, Policy):
            return source
        options: dict[str, Any] = {
            "default": default,
            "known_approvers": known_approvers,
            "known_scorers": known_scorers,
        }
        if source is None:
            return cls.load("policies", **options)
        if isinstance(source, str | Path):
            return cls.load(source, **options)
        if isinstance(source, Mapping):
            return cls.from_object(source, **options)
        if isinstance(source, Sequence):  # pyright: ignore[reportUnnecessaryIsInstance]
            return cls.load(list(source), **options)
        raise HitlError("hitl.policy_input", "expected a policy path, a list of paths, an inline policy or a Policy")

    # ---------------------------------------------------------------- reading

    @property
    def default(self) -> Effect:
        return self._merged.default

    @property
    def rules(self) -> tuple[Rule, ...]:
        return self._merged.rules

    @property
    def approvers(self) -> Mapping[str, ApproverSpec]:
        return self._merged.approvers

    @property
    def risk(self) -> tuple[str, ...]:
        return self._merged.risk

    @property
    def tests(self) -> tuple[PolicyTest, ...]:
        return self._merged.tests

    @property
    def digest(self) -> str:
        """JCS digest of the merged, normalized policy. Recorded on every decision, approval and receipt."""
        return self._merged.digest

    @property
    def bound_paths(self) -> tuple[str, ...]:
        return self._merged.bound_paths

    @property
    def invariants(self) -> tuple[CompiledInvariant, ...]:
        """``invariant/v1`` documents enforced before each action."""
        return self._merged.invariants

    @property
    def files(self) -> tuple[str, ...]:
        return self._merged.files

    @property
    def secrets(self) -> tuple[SecretDeclaration, ...]:
        """Declared secrets (``secrets:``), unioned across files."""
        return self._merged.secrets

    def secret_paths(self, tool: str) -> list[str]:
        """The JSONPaths (over the Action document) this policy declares secret for ``tool``."""
        out: list[str] = []
        for d in self._merged.secrets:
            if d.tool_matcher.match(tool).status != "fail":  # unless the tool pattern surely fails
                out.extend(p for p in d.paths if p not in out)
        return out

    def evaluate(
        self,
        action: Action | Mapping[str, Any],
        facts: Facts | Mapping[str, Any] | None = None,
        *,
        default_timeout_ms: int | None = None,
        masked: Masked | _Derive | None = _DERIVE,
        input_schema: Mapping[str, Any] | None = None,
    ) -> Decision:
        """Pure, synchronous evaluation with the facts given (no IO). ``masked``: the paths of this action whose values
        never appear in reasons or traces. Omitted, they are derived from the policy's ``secrets:``,
        ``input_schema`` and the default secret rules, so ``explain`` and policy tests never print a declared
        secret; ``None`` masks nothing (the gate's ``redact=False``)."""
        a = as_action(action)
        f = Facts.of(facts)
        if isinstance(masked, _Derive):
            masked = masked_for_action(a, self.secret_paths(a.tool), [input_schema] if input_schema else [])
        decision = evaluate_policy(self._merged, a, f, default_timeout_ms=default_timeout_ms, masked=masked)
        full = apply_invariants(self._merged, a, decision, f, default_timeout_ms=default_timeout_ms)
        # A tenant overlay can only tighten. The base policy (its rules and its default) is evaluated on its own
        # and the more restrictive outcome wins, so an overlay rule never turns the base default deny into an ask.
        if a.tenant is not None and any(r.tenant == a.tenant for r in self._merged.rules):
            merged = replace(self._merged, rules=tuple(r for r in self._merged.rules if r.tenant is None))
            base_decision = evaluate_policy(merged, a, f, default_timeout_ms=default_timeout_ms, masked=masked)
            base = apply_invariants(merged, a, base_decision, f, default_timeout_ms=default_timeout_ms)
            if effect_rank(base.effect) > effect_rank(full.effect):
                return base
        return full

    def __repr__(self) -> str:
        return f"Policy(rules={len(self.rules)}, default={self.default!r}, digest={self.digest[:19]}...)"


__all__ = ["Policy", "PolicyInput", "policy_files"]
