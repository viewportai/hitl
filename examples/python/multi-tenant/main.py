"""One worker serves two tenants. Each tenant has its own policy (resolved per call), its own approvers, and its own
receipt chain in the shared store, so tenants never serialize on one chain head and each chain verifies alone. A
read-only view of the store (what a dashboard opens) filters by tenant in the query."""

from __future__ import annotations

import asyncio
import atexit
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from viewportai import hitl
from viewportai.hitl.testing import FakeClock

POLICIES = Path(__file__).parent / "policies"
SCRATCH = Path(tempfile.mkdtemp(prefix="hitl-tenants-"))
atexit.register(shutil.rmtree, SCRATCH, ignore_errors=True)
DB = SCRATCH / "hitl.sqlite"


class Desk:
    name = "desk"

    def __init__(self) -> None:
        self.requests: list[hitl.ApprovalRequest] = []

    async def deliver(self, request: hitl.ApprovalRequest) -> None:
        self.requests.append(request)


desk = Desk()

# region gate
SAFE_TENANT = re.compile(r"^[a-z0-9_-]+$")


def tenant_policy(tenant: str | None) -> Path:
    # The tenant names a file, so accept only a safe name: never "../other" or an absolute path. A resolver that
    # raises denies that tenant (hitl.policy_unavailable).
    if tenant is None or not SAFE_TENANT.match(tenant):
        raise ValueError(f"unknown tenant {tenant!r}")
    return POLICIES / f"{tenant}.yaml"


gate = hitl.Gate(
    # One policy per tenant, resolved per call and cached by content. A tenant whose policy cannot be resolved is
    # denied (hitl.policy_unavailable); the others are unaffected.
    policy_resolver=tenant_policy,
    store=hitl.sqlite(DB),
    redact_key="store",  # development only: production sets VIEWPORT_REDACT_KEY from a secret manager
    receipts=True,  # one hash chain per tenant, in the store
    channels=[desk],
    clock=FakeClock("2026-11-25T10:00:00Z"),
)
# endregion


def refund(tenant: str, amount: int, call_id: str) -> dict[str, Any]:
    return {"tool": "issue_refund", "args": {"order_id": "A-1", "amount": amount}, "call_id": call_id, "tenant": tenant}


async def main() -> None:
    # region tenants
    acme_small = await gate.authorize(refund("acme", 20, "a1"))  # allowed by Acme's policy
    acme_large = await gate.authorize(refund("acme", 900, "a2"), wait=False)  # pending: Acme finance
    globex = await gate.authorize(refund("globex", 20, "g1"))  # denied by Globex's policy

    print(f"acme $20: {acme_small.status}, acme $900: {acme_large.status}, globex $20: {globex.status}")
    # acme $20: allowed, acme $900: pending, globex $20: denied
    print(f"request for tenant: {desk.requests[0].tenant}")  # request for tenant: acme
    # endregion
    assert (acme_small.status, acme_large.status, globex.status) == ("allowed", "pending", "denied")
    assert globex.message == "Globex refunds go through billing, not the agent"
    await acme_small.succeeded()

    # Membership comes from the approval's own tenant policy.
    assert acme_large.approval is not None
    approval_id = acme_large.approval.id
    assert (await gate.respond(approval_id, hitl.approve(by="desk:globex-eve"))).status == "rejected"
    assert (await gate.respond(approval_id, hitl.approve(by="desk:acme-dana"))).status == "accepted"
    run = await gate.authorize(refund("acme", 900, "a2"), wait=False)
    assert run.status == "approved"
    await run.succeeded()

    # region chains
    # A dashboard opens the same file read-only: no migrations, no writes, tenant filters in the query.
    view = hitl.sqlite(DB, readonly=True)
    assert view.receipts is not None
    print(f"chains: {await view.receipts.chains()}")  # chains: ['acme', 'globex']

    for tenant in ("acme", "globex"):
        chain = [r async for r in view.receipts.read(chain=tenant)]
        result = await hitl.verify_receipts(chain)  # each chain verifies alone
        print(f"{tenant} chain: {len(chain)} entries, verified: {result.ok}")  # acme chain: 10 entries, verified: True
    # endregion
    assert await view.receipts.chains() == ["acme", "globex"]
    acme_chain = [r async for r in view.receipts.read(chain="acme")]
    assert all(r["tenant"] == "acme" for r in acme_chain)
    assert not (await view.list(tenant=["globex"])).items, "globex has no approvals"
    assert len((await view.list(tenant=["acme"])).items) == 1

    # The CLI verifies one tenant's chain: `receipts verify <store> --chain <tenant>`.
    for tenant in ("acme", "globex"):
        cli = [str(Path(sys.executable).parent / "viewport-hitl"), "receipts", "verify", str(DB), "--chain", tenant]
        done = await asyncio.to_thread(subprocess.run, cli, capture_output=True, text=True, check=False)
        assert done.returncode == 0, done.stderr

    escape = await gate.authorize(refund("../acme", 20, "x1"))  # an unsafe tenant name never reaches the filesystem
    assert (escape.status, escape.code) == ("denied", "hitl.policy_unavailable")

    print("multi-tenant: ok")


asyncio.run(main())
