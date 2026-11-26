# pyright: reportUnknownLambdaType=false
"""Multi-tenancy (CR-HITL-6, FOUNDATIONS 12.2): per-tenant policies, receipt chains, tenant-filtered reads."""

from __future__ import annotations

import asyncio
import os
import time
from typing import TYPE_CHECKING, Any, cast

import pytest
from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl
from viewportai.hitl.testing import sample_approval

from .helpers import T0, Inbox

if TYPE_CHECKING:
    from pathlib import Path

    from viewportai.core import Event

POLICIES: dict[str, dict[str, Any]] = {
    "acme": {
        "approvers": {"finance": {"channel": "inbox", "members": ["inbox:dana"]}},
        "rules": {
            "refunds": {"allow": "issue_refund"},
            "large": {"ask": "issue_refund", "when": {"args": {"amount": {"gt": 50}}}, "approver": "finance"},
        },
    },
    "beta": {"rules": {"no-refunds": {"deny": "issue_refund", "reason": "Beta never refunds"}}},
}


def refund(tenant: str, amount: int, call: str = "c1") -> dict[str, Any]:
    return {"tool": "issue_refund", "args": {"amount": amount}, "call_id": call, "tenant": tenant}


class World:
    def __init__(self, store: hitl.HitlStore | None = None, **options: Any) -> None:
        self.inbox = Inbox()
        self.calls: list[str | None] = []
        self.events: list[Event] = []
        self.errors: list[hitl.HitlError] = []
        self.store = store or hitl.MemoryStore()

        def resolver(tenant: str | None) -> dict[str, Any]:
            self.calls.append(tenant)
            p = POLICIES.get(tenant) if tenant is not None else None
            if p is None:
                raise LookupError(f"no policy for {tenant}")
            return p

        opts: dict[str, Any] = {
            "store": self.store,
            "clock": FakeClock(T0),
            "ids": SequentialIds(),
            "channels": [self.inbox],
            "receipts": True,
            "sink": self.events.append,
            "on_error": self.errors.append,
            "policy_resolver": resolver,
            **options,
        }
        self.gate = hitl.Gate(**opts)


async def test_two_tenants_get_their_own_policies_and_membership() -> None:
    w = World()
    a = await w.gate.authorize(refund("acme", 900), wait=False)
    assert a.status == "pending"
    assert w.inbox.requests[0].tenant == "acme"
    b = await w.gate.authorize(refund("beta", 900))
    assert b.status == "denied" and b.decision.reason == "Beta never refunds"
    assert (await w.gate.authorize(refund("acme", 5))).status == "allowed"
    assert a.approval is not None
    assert (await w.gate.respond(a.approval.id, hitl.approve(by="inbox:eve"))).status == "rejected"
    assert (await w.gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))).status == "accepted"
    r = await w.gate.authorize(refund("acme", 900), wait=False)
    assert r.status == "approved"
    await r.succeeded()
    tenants = [e.model_dump().get("tenant") for e in w.events]
    assert "acme" in tenants and "beta" in tenants
    assert all(t in ("acme", "beta") for t in tenants)

    receipts: Any = w.store.receipts
    acme = [r async for r in receipts.read(chain="acme")]
    beta = [r async for r in receipts.read(chain="beta")]
    assert all(x["tenant"] == "acme" for x in acme)
    assert all(x["tenant"] == "beta" for x in beta)
    assert [x["seq"] for x in beta] == [1]
    kinds = {x["kind"] for x in acme}
    assert {"decision", "approval_requested", "approval_response", "approval_decided", "executed"} <= kinds
    assert [r async for r in receipts.read()] == []
    assert (await hitl.verify_receipts(acme)).ok
    assert (await hitl.verify_receipts(beta)).ok
    assert await receipts.chains() == ["acme", "beta"]


async def test_parses_are_shared_by_content_never_keyed_by_tenant() -> None:
    shared = {"rules": {"all": {"allow": "*"}}}
    calls: list[str | None] = []

    def resolver(t: str | None) -> dict[str, Any]:
        calls.append(t)
        return dict(shared)

    w = World(policy_resolver=resolver)
    p1 = await w.gate.policy_for("one")
    p2 = await w.gate.policy_for("two")
    assert p1 is p2
    await w.gate.authorize(refund("one", 1))
    await w.gate.authorize({"tool": "issue_refund", "args": {}})
    assert calls == ["one", "two", "one", None]
    with pytest.raises(hitl.HitlError, match="policy_for"):
        _ = w.gate.policy
    assert w.gate.reload().rules == 0
    p3 = await w.gate.policy_for("one")
    assert p3 is not p1 and p3.digest == p1.digest
    assert w.gate.sync.policy_for("one").digest == p1.digest


async def test_the_resolver_may_return_a_policy_or_paths() -> None:
    policy = hitl.Policy.from_object({"rules": {"all": {"deny": "*"}}})
    w = World(policy_resolver=lambda t: policy if t == "p" else ["/no/such/policies"])
    assert (await w.gate.authorize(refund("p", 1))).status == "denied"
    assert await w.gate.policy_for("p") is policy
    assert (await w.gate.authorize(refund("q", 1))).code == "hitl.policy_unavailable"
    with pytest.raises(hitl.HitlError) as e:
        await w.gate.policy_for("q")
    assert e.value.code == "hitl.policy_unavailable"


async def test_a_failing_invalid_or_slow_resolver_denies_only_that_tenant() -> None:
    clock = FakeClock(T0)

    async def resolver(tenant: str | None) -> Any:
        if tenant == "slow":
            await asyncio.Event().wait()
        if tenant == "invalid":
            return {"rules": {"x": {"maybe": "y"}}}
        if tenant == "weird":
            return 42
        if tenant in POLICIES:
            return POLICIES[tenant]
        raise ConnectionError("down")

    w = World(clock=clock, policy_resolver_timeout_ms=1000, policy_resolver=resolver)
    for t in ("gone", "invalid", "weird"):
        r = await w.gate.authorize(refund(t, 900), wait=False)
        assert (r.status, r.code) == ("denied", "hitl.policy_unavailable")
    slow = asyncio.ensure_future(w.gate.authorize(refund("slow", 900), wait=False))
    for _ in range(50):
        if clock.pending:
            break
        await asyncio.sleep(0)
    clock.advance(1000)
    assert (await slow).code == "hitl.policy_unavailable"
    assert (await w.gate.evaluate(refund("gone", 1))).effect == "deny"
    assert [e.code for e in w.errors] == ["hitl.policy_unavailable"] * 5
    assert w.errors[0].details == {"tenant": "gone"}
    assert w.inbox.requests == []
    assert (await w.gate.authorize(refund("acme", 5))).status == "allowed"
    store_receipts: Any = w.store.receipts
    gone = [r async for r in store_receipts.read(chain="gone")]
    assert [r.get("code") for r in gone] == ["hitl.policy_unavailable"]


async def test_a_respond_whose_tenant_policy_is_unavailable_is_rejected() -> None:
    up = [True]

    def resolver(t: str | None) -> dict[str, Any]:
        if not up[0]:
            raise ConnectionError("down")
        return POLICIES[str(t)]

    w = World(policy_resolver=resolver)
    a = await w.gate.authorize(refund("acme", 900), wait=False)
    assert a.approval is not None
    up[0] = False
    r = await w.gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    assert (r.status, r.code) == ("rejected", "hitl.policy_unavailable")
    got = await w.gate.get(a.approval.id)
    assert got is not None and got.status == "pending"


def test_policy_and_policy_resolver_are_exclusive() -> None:
    with pytest.raises(hitl.HitlError, match="not both"):
        hitl.Gate({"rules": {}}, policy_resolver=lambda t: {})
    gate = hitl.Gate(policy_resolver=lambda t: {})
    assert "per tenant" in repr(gate)


async def test_request_renders_with_the_tenants_last_resolved_policy() -> None:
    w = World()
    a = await w.gate.authorize(refund("acme", 900), wait=False)
    assert a.approval is not None
    assert w.gate.request(a.approval, "finance").approver == "finance"
    assert hitl.Gate(policy_resolver=lambda t: {}).request(a.approval, "finance").approver == "finance"


async def test_concurrent_appends_for_two_tenants_do_not_wait_on_each_other() -> None:
    inner = hitl.MemoryStore()
    receipts = inner.receipts
    release = asyncio.Event()

    class Blocking:
        async def append(self, receipt: Any, expected_head: str | None) -> Any:
            if receipt.get("tenant") == "acme":
                await release.wait()
            return await receipts.append(receipt, expected_head)

        async def head(self, chain: str | None = None) -> Any:
            return await receipts.head(chain)

        def read(self, from_seq: int = 1, *, chain: str | None = None, limit: int | None = None) -> Any:
            return receipts.read(from_seq, chain=chain, limit=limit)

    w = World(store=inner, receipts=Blocking())
    slow = asyncio.ensure_future(w.gate.authorize(refund("acme", 5)))
    fast = await w.gate.authorize(refund("beta", 5))
    assert fast.status == "denied"
    assert len([r async for r in receipts.read(chain="beta")]) == 1
    assert [r async for r in receipts.read(chain="acme")] == []
    release.set()
    assert (await slow).status == "allowed"


# ---------------------------------------------------------------- store reads filtered by tenant (Console H8)

DSN = os.environ.get("VIEWPORT_HITL_TEST_POSTGRES_DSN")


async def _seed(store: hitl.HitlStore) -> hitl.Gate:
    gate = hitl.Gate({"x": "ask"}, store=store, clock=FakeClock(T0), ids=SequentialIds(), channels=[Inbox()])
    for t in ("acme", "beta", "gamma"):
        await gate.authorize({"tool": "x", "call_id": f"c-{t}", "tenant": t}, wait=False)
    await gate.authorize({"tool": "x", "call_id": "c-none"}, wait=False)
    return gate


async def _tenants(gate: hitl.Gate, selector: Any) -> list[str | None]:
    out = [a.tenant async for a in gate.pending(tenant=selector)]
    return sorted(out, key=str)


async def _check_filters(store: hitl.HitlStore) -> None:
    gate = await _seed(store)
    assert await _tenants(gate, "acme") == ["acme"]
    assert await _tenants(gate, ["acme", "gamma"]) == ["acme", "gamma"]
    assert await _tenants(gate, [None, "beta"]) == [None, "beta"]
    assert await _tenants(gate, None) == [None]
    assert await _tenants(gate, []) == []
    assert (await store.list(tenant="nobody")).items == ()
    assert len(gate.sync.pending(tenant=("acme",))) == 1


async def test_tenant_filters_memory() -> None:
    await _check_filters(hitl.MemoryStore())


async def test_tenant_filters_sqlite(tmp_path: Path) -> None:
    store = hitl.sqlite(tmp_path / "f.sqlite")
    try:
        await _check_filters(store)
    finally:
        await store.close()


@pytest.mark.skipif(DSN is None, reason="VIEWPORT_HITL_TEST_POSTGRES_DSN is not set")
async def test_tenant_filters_postgres() -> None:
    from viewportai.hitl.postgres import PostgresStore

    store = PostgresStore(DSN or "", prefix=f"hitl_tn{os.getpid()}_{time.time_ns() % 10**6}_")
    try:
        await _check_filters(store)
    finally:
        await store.drop_tables()
        await store.close()


# ---------------------------------------------------------------- read-only stores (Console H2)


async def test_sqlite_read_only_reads_work_and_every_write_raises(tmp_path: Path) -> None:
    path = tmp_path / "ro.sqlite"
    rw = hitl.sqlite(path)
    w = World(store=rw)
    await w.gate.authorize(refund("acme", 900), wait=False)
    await w.gate.authorize(refund("beta", 1))
    await rw.close()

    ro = hitl.sqlite(path, readonly=True)
    assert ro.readonly
    page = await ro.list(tenant=["acme"])
    assert len(page.items) == 1
    a = page.items[0]
    assert [r["seq"] async for r in ro.receipts.read(chain="acme", limit=1)] == [1]
    assert await ro.receipts.chains() == ["acme", "beta"]
    sample = sample_approval()
    writes: list[Any] = [
        lambda: ro.create_or_get(a),
        lambda: ro.update(a.evolve(version=a.version + 1), a.version),
        lambda: ro.reserve(key="k", amount=1, max=5, window_ms=1000, ttl_ms=1000, now=0),
        lambda: ro.commit("x", 0),
        lambda: ro.release("x"),
        lambda: ro.put_grant(cast("Any", None)),
        lambda: ro.revoke_grant("g", "now"),
        lambda: ro.put_execution(cast("Any", None)),
        lambda: ro.settle_execution("k", ok=True, settled_at="now"),
        lambda: ro.delete_execution("k"),
        lambda: ro.append_history(cast("Any", None), now=0, retention_ms=None, max_entries=1),
        lambda: ro.receipts.append({"seq": 9, "tenant": "acme"}, None),
        # F2: secrets (the redaction key) are never readable through a read-only store.
        lambda: ro.get_secret("redact:none"),
        lambda: ro.put_secret_if_absent("redact:none", "x"),
        lambda: ro.put_secret("redact:none", "x"),
    ]
    for write in writes:
        with pytest.raises(hitl.HitlError) as e:
            await write()
        assert e.value.code == "hitl.read_only"
    assert sample.id
    # A gate on a read-only store fails closed.
    g = hitl.Gate(POLICIES["acme"], store=ro, channels=[Inbox()])
    assert (await g.authorize(refund("acme", 900, "c9"), wait=False)).code == "hitl.store_unavailable"
    await ro.close()
    with pytest.raises(hitl.HitlError) as missing:
        await hitl.sqlite(tmp_path / "missing.sqlite", readonly=True).get("x")
    assert missing.value.code == "hitl.store_unavailable"


@pytest.mark.skipif(DSN is None, reason="VIEWPORT_HITL_TEST_POSTGRES_DSN is not set")
async def test_postgres_read_only_and_tenant_chain_locks() -> None:
    import psycopg

    from viewportai.hitl.postgres import PostgresStore

    prefix = f"hitl_ro{os.getpid()}_{time.time_ns() % 10**6}_"
    rw = PostgresStore(DSN or "", prefix=prefix)
    try:
        w = World(store=rw)
        await w.gate.authorize(refund("acme", 900), wait=False)
        ro = PostgresStore(DSN or "", prefix=prefix, readonly=True)
        assert len((await ro.list(tenant="acme")).items) == 1
        with pytest.raises(hitl.HitlError) as e:
            await ro.commit("x", 0)
        assert e.value.code == "hitl.read_only"
        with pytest.raises(hitl.HitlError) as secret:
            await ro.get_secret("redact:none")
        assert secret.value.code == "hitl.read_only"
        with pytest.raises(hitl.HitlError):
            await ro.receipts.append({"seq": 1, "tenant": "acme"}, None)
        # The session itself is read-only too.
        conn = await ro._new_conn()  # pyright: ignore[reportPrivateUsage]
        with pytest.raises(psycopg.Error, match="read-only"):
            await conn.execute(cast("Any", f"DELETE FROM {prefix}approvals"))
        await conn.close()
        await ro.close()

        # Hold acme's chain lock in another transaction: beta still appends.
        holder = await psycopg.AsyncConnection.connect(DSN or "")
        await holder.execute("BEGIN")
        await holder.execute(
            "SELECT pg_advisory_xact_lock(hashtext(%s))", (f"viewport_hitl_receipts:{prefix}receipts:t:acme",)
        )
        acme = asyncio.ensure_future(w.gate.authorize(refund("acme", 5, "c2")))
        assert (await w.gate.authorize(refund("beta", 5, "c3"))).status == "denied"
        await asyncio.sleep(0.05)
        assert not acme.done()
        await holder.execute("COMMIT")
        await holder.close()
        assert (await acme).status == "allowed"
    finally:
        await rw.drop_tables()
        await rw.close()


# ---------------------------------------------------------------- viewport-hitl receipts verify --chain


async def test_receipts_verify_one_tenant_chain(tmp_path: Path) -> None:
    from viewportai.hitl import _cli as cli

    file = tmp_path / "r.jsonl"
    w = World(receipts=str(file), policy_resolver=lambda t: {"rules": {"r": {"allow": "*"}}})
    for t in ("acme", "beta", "we/ird.."):
        await w.gate.authorize(refund(t, 5))
    assert await hitl.FileReceipts(file).chains() == ["acme", "beta", "we/ird.."]
    assert sorted(p.name for p in (tmp_path / "r.tenants").iterdir()) == [
        "acme.jsonl",
        "beta.jsonl",
        "we%2Fird%2E%2E.jsonl",
    ]
    out: list[str] = []
    err: list[str] = []
    io = cli.Io(out=out.append, err=err.append)
    assert await cli.receipts_verify(str(file), chain="acme", io=io) == 0
    assert out[0].startswith("ok (chain acme): 1 receipts")
    assert await cli.receipts_verify(str(file), chain="nobody", io=io) == 1
    assert "no receipts on chain nobody" in err[0]
    db = tmp_path / "v.sqlite"
    store = hitl.sqlite(db)
    await World(store=store).gate.authorize(refund("beta", 5))
    await store.close()
    out.clear()
    assert await cli.receipts_verify(str(db), chain="beta", io=io) == 0
    assert out[0].startswith("ok (chain beta): 1 receipts")
    assert await asyncio.to_thread(cli.run, ["receipts", "verify", str(file), "--chain", "beta"], io) == 0


# ---------------------------------------------------------------- overlays only tighten (review M2)


def test_tenant_overlays_only_tighten(tmp_path: Path) -> None:
    (tmp_path / "base.yaml").write_text(
        "default: deny\napprovers: { ops: { channel: inbox } }\n"
        "rules:\n  refunds: { ask: issue_refund, approver: ops }\n  reads: { allow: lookup }\n"
    )
    (tmp_path / "tenants" / "acme").mkdir(parents=True)
    (tmp_path / "tenants" / "acme" / "acme.yaml").write_text(
        "rules:\n  acme-drops: { ask: drop_database }\n  acme-lookups: { ask: lookup }\n"
    )
    p = hitl.Policy.load(tmp_path)
    drop = p.evaluate({"tool": "drop_database", "tenant": "acme"})
    assert (drop.effect, drop.rules) == ("deny", ())
    assert p.evaluate({"tool": "lookup", "tenant": "acme"}).effect == "ask"
    assert p.evaluate({"tool": "lookup", "tenant": "beta"}).effect == "allow"
    (tmp_path / "tenants" / "acme" / "acme.yaml").write_text("rules:\n  r: { ask: x, on_timeout: allow }\n")
    with pytest.raises(hitl.PolicyError) as e:
        hitl.Policy.load(tmp_path)
    assert "overlay_on_timeout_allow" in [i.code for i in e.value.issues]
