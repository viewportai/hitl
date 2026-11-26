"""``Authorization``: what a caller acts on (DESIGN 2.3). A value: denied, expired and pending are outcomes."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

from ._errors import ActionDenied, ApprovalPending

if TYPE_CHECKING:
    from ._types import Action, Approval, AuthorizationStatus
    from .policy import Decision

Settle = Callable[[bool, BaseException | None], Awaitable[None]]
Renew = Callable[[], Awaitable[bool]]
KeepAlive = Callable[[], Callable[[], None]]


class Authorization:
    """The outcome of ``gate.authorize``. After executing a granted action call ``succeeded()`` or ``failed(err)``
    so limit reservations commit or release and the ``executed`` receipt is written; ``@gate`` and ``gate.wrap``
    do it for you."""

    __slots__ = (
        "_args",
        "_keep_alive",
        "_renew",
        "_settle",
        "_settled",
        "action",
        "approval",
        "code",
        "consumed",
        "decision",
        "execution_key",
        "message",
        "status",
    )

    def __init__(
        self,
        *,
        status: AuthorizationStatus,
        action: Action,
        decision: Decision,
        args: Any = None,  # noqa: ANN401 - args are any JSON
        approval: Approval | None = None,
        message: str = "",
        code: str | None = None,
        consumed: bool = False,
        settle: Settle | None = None,
        execution_key: str | None = None,
        renew: Renew | None = None,
        keep_alive: KeepAlive | None = None,
    ) -> None:
        self.status: AuthorizationStatus = status
        self.action = action
        self.decision = decision
        self.approval = approval
        self.message = message
        """What to tell the model on refusal."""
        self.code = code
        """Machine reason for refusals, e.g. ``hitl.no_approver``, ``hitl.invalid_args``, ``hitl.already_used``."""
        self.consumed = consumed
        """True when this authorization consumed its approval (or reserved limits for an allow)."""
        # Refusals may carry args JSON cannot represent (that is why they were refused): keep a readable copy.
        self.execution_key = execution_key
        """The durable execution key (D1), set when the action was granted with ``execution_key=`` or with
        ``adapter=`` plus a ``call_id`` (then ``<adapter>:<scope>:<call_id>:<digest>``); None otherwise. Persist it
        with the job and settle from any process sharing the store: ``await gate.settle(key, ok=True)`` or
        ``gate.sync.settle(key, ok=True)``. Unsettled executions are released by ``sweep`` with ``hitl.unsettled``."""
        self._args = json.dumps(args, default=repr) if args is not None else None
        self._settle = settle
        self._renew = renew
        self._keep_alive = keep_alive
        self._settled = False

    def __getstate__(self) -> dict[str, Any]:
        """Pickle without the settle callback (it closes over the gate): a pickled Authorization is a record."""
        state = {k: getattr(self, k) for k in self.__slots__}
        state["_settle"] = state["_renew"] = state["_keep_alive"] = None
        return state

    def __setstate__(self, state: dict[str, Any]) -> None:
        for k, v in state.items():
            object.__setattr__(self, k, v)

    @property
    def args(self) -> Any:  # noqa: ANN401 - args are any JSON
        """The args to execute with: the approver's edited args when there were edits. A fresh copy each time."""
        return json.loads(self._args) if self._args is not None else None

    async def renew(self) -> bool:
        """Extend this grant's execution lease (keys the gate derived are leased, N2). False when the lease was lost to
        a takeover, or when there is nothing to renew (host keys are not leased)."""
        return await self._renew() if self._renew is not None else False

    def keep_alive(self) -> Callable[[], None]:
        """Renew the lease every ``execution_lease / 3`` while the effect runs; call the returned function when it
        ends. Execution wrappers (``gate.wrap`` and the adapters) do this for you."""
        return self._keep_alive() if self._keep_alive is not None else _noop

    @property
    def retryable(self) -> bool:
        """True for refusals worth retrying later (``hitl.execution_in_progress``: the same call is executing
        elsewhere)."""
        return self.code == "hitl.execution_in_progress"

    @property
    def granted(self) -> bool:
        """True only for allow, or an ask that ended approved."""
        return self.status in ("allowed", "approved")

    @property
    def pending(self) -> bool:
        return self.status == "pending"

    def raise_for_status(self) -> Authorization:
        """Raise ``ActionDenied`` or ``ApprovalPending`` when not granted. Returns ``self`` for chaining."""
        if self.granted:
            return self
        if self.status == "pending" and self.approval is not None:
            raise ApprovalPending(self, self.approval)
        raise ActionDenied(self)

    async def succeeded(self) -> None:
        """After execution: commit limit reservations and write the ``executed`` receipt. Idempotent."""
        if self._settled:
            return
        self._settled = True
        if self._settle is not None:
            await self._settle(True, None)

    async def failed(self, error: BaseException | None = None) -> None:
        """After a failed execution: release limit reservations and record the error type. Idempotent."""
        if self._settled:
            return
        self._settled = True
        if self._settle is not None:
            await self._settle(False, error)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"status": self.status, "granted": self.granted, "message": self.message}
        if self.code:
            out["code"] = self.code
        out["decision"] = self.decision.to_json()
        out["approval_id"] = self.approval.id if self.approval is not None else None
        return out

    def __bool__(self) -> bool:
        return self.granted

    def __repr__(self) -> str:
        extra = f", code={self.code!r}" if self.code else ""
        aid = f", approval={self.approval.id!r}" if self.approval is not None else ""
        return f"Authorization(status={self.status!r}, tool={self.action.tool!r}{aid}{extra})"


def _noop() -> None:
    return None


__all__ = ["Authorization"]
