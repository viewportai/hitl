"""Approvers (DESIGN 4.3) resolve an ``ask``. One answer type for people and code: a review. A human approver delivers
through a channel and defers (the answer arrives later through ``gate.respond``), or prompts in place on interactive
channels in wait mode. Code approvers return a review built with ``approve()`` / ``deny()``."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, TypeAlias, overload

from ._types import Approval, Delivered, GrantSpec, ReviewInput
from .approval import ApprovalRequest
from .channel import Channel, Delivers, Prompts


@dataclass(frozen=True, slots=True)
class Deferred:
    """A human was notified; the answer arrives later. Carries the deliveries to record on the approval."""

    deliveries: tuple[Delivered, ...] = ()


@dataclass(frozen=True, slots=True)
class ApproverContext:
    approval: Approval
    """The approval as stored when the approver runs."""
    wait: bool
    """True in wait mode: interactive channels may prompt in place."""
    channels: Mapping[str, Channel] = field(default_factory=dict[str, Channel])


class Approver(Protocol):
    """Something that resolves an ask. Code approvers answer; human approvers deliver and defer."""

    @property
    def name(self) -> str: ...
    @property
    def kind(self) -> Literal["human", "code"]: ...
    async def review(self, request: ApprovalRequest, ctx: ApproverContext) -> ReviewInput | Deferred: ...


# ---------------------------------------------------------------- review helpers


def approve(
    *,
    by: str | None = None,
    reason: str | None = None,
    edited_args: Any = None,  # noqa: ANN401 - args are any JSON
    remember: GrantSpec | Mapping[str, Any] | None = None,
    id: str | None = None,
    digest: str | None = None,
) -> ReviewInput:
    """An approving review: ``await gate.respond(approval_id, hitl.approve(by="slack:U1"))``. ``edited_args`` approves
    different args (the rule needs ``edits: true``; policy re-evaluates them). ``remember`` stores a grant."""
    return ReviewInput(
        answer="approve",
        by=by,
        reason=reason,
        edited_args=edited_args,
        remember=GrantSpec.model_validate(remember) if isinstance(remember, Mapping) else remember,
        id=id,
        digest=digest,
    )


def deny(
    *,
    by: str | None = None,
    message: str | None = None,
    reason: str | None = None,
    id: str | None = None,
    digest: str | None = None,
) -> ReviewInput:
    """A denying review. Deny is a veto. ``message`` is returned to the model."""
    return ReviewInput(answer="deny", by=by, message=message, reason=reason, id=id, digest=digest)


def escalate(*, by: str | None = None, reason: str | None = None) -> ReviewInput:
    """Abstain and pass to the next approver in a chain."""
    return ReviewInput(answer="escalate", by=by, reason=reason)


# ---------------------------------------------------------------- built-ins


@dataclass(frozen=True, slots=True)
class HumanApprover:
    """A person answering through a channel (what YAML ``approvers:`` entries construct)."""

    channel: Channel | str
    name: str
    kind: Literal["human", "code"] = "human"
    to: str | None = None
    """Destination on the channel (``#finance-approvals``, an email address) when the policy gives none."""

    async def review(self, request: ApprovalRequest, ctx: ApproverContext) -> ReviewInput | Deferred:
        if request.to is None and self.to is not None:
            request = request.model_copy(update={"to": self.to})
        ch = ctx.channels.get(self.channel) if isinstance(self.channel, str) else self.channel
        if ch is None:
            raise LookupError(f'channel "{self.channel}" is not configured')
        if isinstance(ch, Prompts) and ctx.wait:
            review = await ch.prompt(request)
            return review if review is not None else Deferred()
        already = any(d.channel == ch.name and d.approver == request.approver for d in ctx.approval.deliveries)
        if already or not isinstance(ch, Delivers):
            return Deferred()
        ref = await ch.deliver(request)
        return Deferred((Delivered(channel=ch.name, ref=ref),))


def human(channel: Channel | str, *, to: str | None = None, name: str | None = None) -> HumanApprover:
    """A person answering through ``channel``, optionally at ``to`` (``#finance-approvals``, an email address; a
    policy ``to:`` wins). Deliveries are recorded and never repeated; interactive channels (the terminal) prompt in
    place in wait mode."""
    return HumanApprover(channel=channel, name=name or (channel if isinstance(channel, str) else channel.name), to=to)


ReviewFn: TypeAlias = Callable[[ApprovalRequest], "ReviewInput | Awaitable[ReviewInput]"]


async def _call(fn: ReviewFn, request: ApprovalRequest) -> object:
    out = fn(request)
    return await out if inspect.isawaitable(out) else out


@dataclass(frozen=True, slots=True)
class AutoApprover:
    """Code decides. Reviews are recorded ``by: "auto:<name>"``. Anything other than a review denies (fail closed)."""

    name: str
    fn: ReviewFn
    kind: Literal["human", "code"] = "code"

    async def review(self, request: ApprovalRequest, ctx: ApproverContext) -> ReviewInput | Deferred:
        r = await _call(self.fn, request)
        if not isinstance(r, ReviewInput):
            return deny(reason=f"approver {self.name} returned no review", message="Not approved")
        return r.model_copy(update={"by": f"auto:{self.name}"})


@overload
def auto(name: str, fn: ReviewFn, /) -> AutoApprover: ...
@overload
def auto(name: str, /) -> Callable[[ReviewFn], AutoApprover]: ...
def auto(name: str, fn: ReviewFn | None = None, /) -> AutoApprover | Callable[[ReviewFn], AutoApprover]:
    """A code approver, by the name YAML uses (``approver: kyc``)::

    @hitl.auto("kyc")
    async def kyc(request):
        return hitl.approve() if await kyc_ok(request.args) else hitl.deny(message="KYC failed")
    """
    if fn is not None:
        return AutoApprover(name, fn)
    return lambda f: AutoApprover(name, f)


@dataclass(frozen=True, slots=True)
class ChainApprover:
    """Asks in order; the first answer that is not ``escalate`` wins; everyone escalating denies."""

    name: str
    approvers: tuple[Approver, ...]

    @property
    def kind(self) -> Literal["human", "code"]:
        return "human" if any(a.kind == "human" for a in self.approvers) else "code"

    async def review(self, request: ApprovalRequest, ctx: ApproverContext) -> ReviewInput | Deferred:
        for a in self.approvers:
            r = await a.review(request, ctx)
            if isinstance(r, Deferred):
                return r
            if r.answer != "escalate":
                return r if r.by is not None else r.model_copy(update={"by": f"auto:{a.name}"})
        return deny(by=f"auto:{self.name}", reason="Every approver in the chain escalated", message="Not approved")


def chain(name: str, *approvers: Approver) -> ChainApprover:
    """``chain("triage", rules_bot, finance)``: the Inspect AI approver chain, made durable."""
    return ChainApprover(name, approvers)


@dataclass(frozen=True, slots=True)
class QuorumApprover:
    """``n`` approvals across the listed code approvers; any deny vetoes. For several humans use ``quorum:`` on the
    approver in YAML (with ``members``), which counts distinct people answering through channels."""

    name: str
    n: int
    approvers: tuple[Approver, ...]
    kind: Literal["human", "code"] = "code"

    async def review(self, request: ApprovalRequest, ctx: ApproverContext) -> ReviewInput | Deferred:
        results = await asyncio.gather(*(a.review(request, ctx) for a in self.approvers))
        reviews = [r for r in results if isinstance(r, ReviewInput)]
        veto = next((r for r in reviews if r.answer == "deny"), None)
        if veto is not None:
            return veto.model_copy(update={"by": f"auto:{self.name}"})
        yes = sum(1 for r in reviews if r.answer == "approve")
        if yes >= self.n:
            return approve(by=f"auto:{self.name}", reason=f"{yes} of {len(self.approvers)} approved")
        if any(isinstance(r, Deferred) for r in results):
            return deny(
                by=f"auto:{self.name}",
                reason="quorum() counts code approvers; use quorum: in YAML for people",
                message="Not approved",
            )
        return deny(by=f"auto:{self.name}", reason=f"only {yes} of {self.n} required approvals", message="Not approved")


def quorum(name: str, n: int, *approvers: Approver) -> QuorumApprover:
    """``quorum("two-bots", 2, bot_a, bot_b, bot_c)``."""
    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= len(approvers):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ValueError(f"quorum({name}): n must be an integer between 1 and {len(approvers)}")
    return QuorumApprover(name, n, approvers)


def approvers_by_name(approvers: Mapping[str, Approver] | Sequence[Approver]) -> dict[str, Approver]:
    return dict(approvers) if isinstance(approvers, Mapping) else {a.name: a for a in approvers}


__all__ = [
    "Approver",
    "ApproverContext",
    "AutoApprover",
    "ChainApprover",
    "Deferred",
    "HumanApprover",
    "QuorumApprover",
    "approve",
    "auto",
    "chain",
    "deny",
    "escalate",
    "human",
    "quorum",
]
