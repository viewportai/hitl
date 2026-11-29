# Untyped data in tests (vectors are untyped YAML):
# unknown-type reports are off, every other strict check stays on.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false
# pyright: reportUnknownVariableType=false, reportUnknownLambdaType=false
"""Python runner for spec/conformance (contract at the top of scripts/conformance.mjs). Checks each vector's own
``expect`` blocks and, when HITL_CONFORMANCE_OUT is set, writes the observable results for cross-language diffing."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
from viewportai.core import SpecError, parse_duration
from viewportai.core.testing import FakeClock, SequentialIds, run_crash_scenarios
from viewportai.core.yaml import load_yaml

from viewportai import hitl
from viewportai.hitl._digest import action_digest, freeze_args
from viewportai.hitl._errors import PolicyError
from viewportai.hitl._time import parse_iso
from viewportai.hitl._types import Action, Approval, Requirement, Review
from viewportai.hitl.approval import EditCheck, ReviewContext, apply_review, cancel, expire_if_due
from viewportai.hitl.crypto import (
    LinkClaims,
    ed25519_public_key,
    sign_link_token,
    sign_slack,
    sign_standard_webhook,
    status_request_payload,
    verify_ed25519_webhook,
    verify_link_token,
    verify_slack,
    verify_standard_webhook,
)
from viewportai.hitl.invariants import HistoryOptions, parse_invariants, record_approval
from viewportai.hitl.policy import Facts, Policy, normalize_document
from viewportai.hitl.receipts import ChainHead, digest_receipt, seal, verify_receipts
from viewportai.hitl.redact import SECRET_KEY_SUFFIXES, SECRET_KEYS, redact_secrets, redaction_marker
from viewportai.hitl.redact_declared import mask_declared

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping

Doc = dict[str, Any]
ROOT = Path(__file__).resolve().parents[2] / "spec" / "conformance"
RESULTS: list[Doc] = []


def _decode_concat(v: Any) -> Any:
    """Vector encoding (spec/conformance/README.md): any string may be written as ``{concat: [parts]}``, so no tracked
    file holds a credential-shaped literal. Decoded before use."""
    if isinstance(v, list):
        return [_decode_concat(x) for x in cast("list[Any]", v)]
    if isinstance(v, dict):
        d = cast("dict[str, Any]", v)
        parts = d.get("concat")
        if len(d) == 1 and isinstance(parts, list) and all(isinstance(x, str) for x in cast("list[Any]", parts)):
            return "".join(cast("list[str]", parts))
        return {k: _decode_concat(x) for k, x in d.items()}
    return v


def _vectors(suite: str, root: Path | None = None) -> list[tuple[str, Doc]]:
    folder = (root or ROOT) / suite
    if not folder.is_dir():
        return []
    return [
        (f"{suite}/{f.name}", cast("Doc", _decode_concat(load_yaml(f.read_text("utf-8")).value)))
        for f in sorted(folder.iterdir(), key=lambda p: p.name)
        if f.name.endswith(".yaml")
    ]


def _record(file: str, name: str, fields: Doc) -> None:
    RESULTS.append({"file": file, "case": name, **fields})


@pytest.fixture(scope="module", autouse=True)
def _write_results() -> Iterator[None]:
    yield
    out = os.environ.get("HITL_CONFORMANCE_OUT")
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(json.dumps(RESULTS, indent=2, ensure_ascii=False) + "\n", "utf-8")


def _policy_of(spec: object, overlays: object = None) -> Policy:
    """``overlays: { <tenant>: document | [documents] }`` load as tenant overlays (``policies/tenants/<tenant>/``)."""
    docs = [normalize_document(d) for d in (spec if isinstance(spec, list) else [spec])]  # pyright: ignore[reportUnknownVariableType]
    for tenant, o in cast("dict[str, object]", overlays or {}).items():
        for d in cast("list[object]", o) if isinstance(o, list) else [o]:
            docs.append(normalize_document(d, tenant=tenant))
    return Policy.from_documents(docs)


def _cases(suite: str, key: str = "cases", root: Path | None = None) -> list[Any]:
    return [
        pytest.param(file, doc, c, id=f"{file}::{c['name']}")
        for file, doc in _vectors(suite, root)
        for c in cast("list[Doc]", doc.get(key, []))
    ]


# ---------------------------------------------------------------- policy-eval


@pytest.mark.parametrize(("file", "doc", "case"), _cases("policy-eval"))
def test_policy_eval(file: str, doc: Doc, case: Doc) -> None:
    policy = _policy_of(doc["policy"], doc.get("overlays"))
    options: Doc = case.get("options") or {}
    decision = policy.evaluate(
        case["action"], Facts.of(case.get("facts")), default_timeout_ms=options.get("default_timeout_ms", 3_600_000)
    )
    out = decision.to_json()
    _record(file, case["name"], {"decision": out})
    expect: Doc = case["expect"]
    for key in ("effect", "rules", "requirements", "reason", "edits", "on_timeout", "timeout_ms", "limited"):
        if key in expect:
            assert out[key] == expect[key], key
    for rule, status in (expect.get("trace") or {}).items():
        found = next((t for t in out["trace"] if t["rule"] == rule), None)
        assert found is not None and found["status"] == status, f"trace.{rule}"


# ---------------------------------------------------------------- policy-invalid


@pytest.mark.parametrize(("file", "doc", "case"), _cases("policy-invalid"))
def test_policy_invalid(file: str, doc: Doc, case: Doc) -> None:
    with pytest.raises(PolicyError) as err:
        _policy_of(case["policy"], case.get("overlays"))
    issues = [{"path": i.path, "code": i.code} for i in err.value.issues]
    _record(file, case["name"], {"issues": issues})
    for want in case.get("issues") or []:
        assert want in issues
    if "issues_contain_code" in case:
        assert case["issues_contain_code"] in [i["code"] for i in issues]


# ---------------------------------------------------------------- digest


@pytest.mark.parametrize(("file", "doc", "case"), _cases("digest"))
def test_digest(file: str, doc: Doc, case: Doc) -> None:
    out: Doc = {}
    args = json.loads(case["args_json"]) if isinstance(case.get("args_json"), str) else case.get("args")
    if "args" in case or "args_json" in case:
        try:
            f = freeze_args(args)
            out["args_jcs"] = f.text
            out["args_digest"] = f.digest
        except hitl.HitlError as e:
            out["error"] = e.code
        assert out.get("error") == case.get("expect_error")
    if "action" in case:
        action = Action.model_validate(case["action"])
        bound: list[str] = case.get("bound_paths") or []
        f = freeze_args(action.args)
        out["action_digest"] = action_digest(action, f.digest, bound)
        noise = action.model_copy(update={"context": {**(action.context or {}), "trace_id": "changed"}})
        assert action_digest(noise, f.digest, bound) == out["action_digest"]
        staging = action.model_copy(update={"context": {**(action.context or {}), "env": "staging"}})
        assert action_digest(staging, f.digest, bound) != out["action_digest"]
    for k in ("expect_args_jcs", "expect_args_digest", "expect_action_digest"):
        if k in case:
            assert out[k.removeprefix("expect_")] == case[k], k
    _record(file, case["name"], out)


# ---------------------------------------------------------------- lifecycle


def _summary(a: Approval) -> Doc:
    j = a.to_json()
    return {
        "status": j["status"],
        "version": j["version"],
        "decided_by": j["decided_by"],
        "decided_at": j["decided_at"],
        "use_by": j["use_by"],
        "message": j["message"],
        "granted_digest": j["granted_digest"],
        "granted_args": j["granted_args"],
        "requirements": j["requirements"],
        "reviews": [r["id"] for r in j["reviews"]],
    }


@pytest.mark.parametrize(("file", "doc", "case"), _cases("lifecycle"))
def test_lifecycle(file: str, doc: Doc, case: Doc) -> None:
    base: Doc = doc["base"]
    approval = Approval.model_validate({**base["approval"], **(case.get("approval") or {})})
    cx: Doc = {**base["context"], **(case.get("context") or {})}
    now = parse_iso(cx["now"])
    use_by_ms = float(cx["use_by_ms"])
    approvers = _policy_of({"approvers": cx.get("approvers") or {}}).approvers
    out: Doc
    if case["op"] == "review":
        edit_raw: Doc | None = cx.get("edit")
        edit = (
            EditCheck(
                args=edit_raw["args"],
                digest=edit_raw["digest"],
                effect=edit_raw["effect"],
                requirements=[Requirement.model_validate(r) for r in edit_raw["requirements"]],
                reason=edit_raw["reason"],
            )
            if edit_raw
            else None
        )
        r = apply_review(
            approval,
            Review.model_validate(case["review"]),
            ReviewContext(
                now=now,
                use_by_ms=use_by_ms,
                approvers=approvers,
                trusted=cx.get("trusted") is True,
                reviewer_identity=cx.get("reviewer_identity"),
                actor_identity=cx.get("actor_identity"),
                default_channel=cx["default_channel"] if isinstance(cx.get("default_channel"), str) else None,
                edit=edit,
            ),
        )
        out = {"kind": r.kind}
        if r.kind == "accepted":
            out["decided"] = r.decided
        if r.code is not None:
            out["code"] = r.code
        out["approval"] = _summary(r.approval)
    else:
        nxt = (
            expire_if_due(approval, now, use_by_ms)
            if case["op"] == "expire"
            else cancel(approval, str(case["reason"]), now)
        )
        out = {"changed": nxt is not None}
        if nxt is not None:
            out["approval"] = _summary(nxt)
    _record(file, case["name"], out)
    summary: Doc = out.get("approval") or {}
    for k, v in case["expect"].items():
        assert (out[k] if k in out else summary.get(k)) == v, k


# ---------------------------------------------------------------- receipts


def _chains() -> list[Any]:
    return [
        pytest.param(file, chain, id=f"{file}::{chain['name']}")
        for file, doc in _vectors("receipts")
        for chain in cast("list[Doc]", doc.get("chains", []))
    ]


def _sealed(chain: Doc) -> list[Doc]:
    out: list[Doc] = []
    for e in chain["entries"]:
        prev = out[-1] if out else None
        out.append(seal(e["entry"], ChainHead(prev["seq"], prev["entry_digest"]) if prev else None, e["id"], e["at"]))
    return out


@pytest.mark.parametrize(("file", "chain"), _chains())
async def test_receipts(file: str, chain: Doc) -> None:
    sealed = _sealed(chain)
    digests = [r["entry_digest"] for r in sealed]
    _record(file, f"{chain['name']}: digests", {"digests": digests})
    assert digests == chain["expect_digests"]
    for v in chain.get("verify") or []:
        rs = [dict(r) for r in sealed]
        m: Doc | None = v.get("mutate")
        if m:
            for i, r in enumerate(rs):
                if r["seq"] == m["seq"]:
                    changed = {**r, **m["set"]}
                    if m.get("reseal"):
                        changed["entry_digest"] = digest_receipt(changed)
                    rs[i] = changed
        if isinstance(v.get("drop"), int):
            rs = [r for r in rs if r["seq"] != v["drop"]]
        res = await verify_receipts(rs, anchor=v.get("anchor"))
        out: Doc = {"ok": res.ok, "count": res.count, "head_seq": res.head.seq if res.head else None}
        if res.error is not None:
            out["error_seq"] = res.error.seq
        _record(file, f"{chain['name']}: {v['name']}", out)
        for k, want in v["expect"].items():
            assert out[k] == want, f"{v['name']}: {k}"


# ---------------------------------------------------------------- signatures


def _code(ok: bool, code: str | None) -> str:
    return "ok" if ok else (code or "error")


@pytest.mark.parametrize(("file", "doc"), [pytest.param(f, d, id=f) for f, d in _vectors("signatures")])
def test_signatures(file: str, doc: Doc) -> None:
    for s in doc.get("slack") or []:
        sig = sign_slack(str(s["secret"]), int(s["timestamp"]), str(s["body"]))
        _record(file, f"slack: {s['name']}", {"signature": sig})
        assert sig == s["expect_signature"]
        for v in s.get("verify") or []:
            headers = {"x-slack-request-timestamp": str(s["timestamp"])}
            if isinstance(v.get("signature"), str):
                headers["x-slack-signature"] = v["signature"]
            r = verify_slack(str(s["secret"]), headers, str(s["body"]), float(v["now"]))
            _record(file, f"slack: {s['name']} / {v['name']}", {"result": _code(r.ok, r.code)})
            assert _code(r.ok, r.code) == v["expect"], v["name"]
    for s in doc.get("standard_webhooks") or []:
        sig = sign_standard_webhook(str(s["secret"]), str(s["id"]), int(s["timestamp"]), str(s["body"]))
        _record(file, f"standard webhooks: {s['name']}", {"signature": sig})
        assert sig == s["expect_signature"]
        for v in s.get("verify") or []:
            headers = {
                "webhook-id": str(s["id"]),
                "webhook-timestamp": str(s["timestamp"]),
                "webhook-signature": str(v.get("signature")),
            }
            r = verify_standard_webhook(str(s["secret"]), headers, str(s["body"]), float(v["now"]))
            _record(file, f"standard webhooks: {s['name']} / {v['name']}", {"result": _code(r.ok, r.code)})
            assert _code(r.ok, r.code) == v["expect"], v["name"]
    for s in doc.get("status_requests") or []:
        payload = status_request_payload(str(s["approval_id"]))
        sig = sign_standard_webhook(str(s["secret"]), str(s["id"]), int(s["timestamp"]), payload)
        _record(file, f"status requests: {s['name']}", {"payload": payload, "signature": sig})
        assert payload == s["expect_payload"]
        assert sig == s["expect_signature"]
    for s in doc.get("ed25519_webhooks") or []:
        key = ed25519_public_key(str(s["public_key"]))
        for v in s.get("verify") or []:
            headers = {
                "webhook-id": str(s["id"]),
                "webhook-timestamp": str(s["timestamp"]),
                "webhook-signature": str(v["signature"]),
            }
            r = verify_ed25519_webhook(key, headers, str(s["payload"]), float(v["now"]))
            _record(file, f"ed25519 webhooks: {s['name']} / {v['name']}", {"result": _code(r.ok, r.code)})
            assert _code(r.ok, r.code) == v["expect"], v["name"]
    for s in doc.get("link_tokens") or []:
        token = sign_link_token(str(s["secret"]), cast("LinkClaims", s["claims"]))
        _record(file, f"link tokens: {s['name']}", {"token": token})
        assert token == s["expect_token"]
        for v in s.get("verify") or []:
            r = verify_link_token(str(v.get("secret", s["secret"])), str(s["expect_token"]), float(v["now"]))
            _record(file, f"link tokens: {s['name']} / {v['name']}", {"result": _code(r.ok, r.code)})
            assert _code(r.ok, r.code) == v["expect"], v["name"]


# ---------------------------------------------------------------- redact


@pytest.mark.parametrize(("file", "doc"), [pytest.param(f, d, id=f) for f, d in _vectors("redact")])
def test_redact_key_list(file: str, doc: Doc) -> None:
    assert list(doc["keys"]) == list(SECRET_KEYS)
    assert list(doc["suffixes"]) == list(SECRET_KEY_SUFFIXES)


@pytest.mark.parametrize(("file", "doc", "case"), _cases("redact"))
def test_redact(file: str, doc: Doc, case: Doc) -> None:
    key = str(doc["key"])
    declared = mask_declared(
        case["args"],
        lambda v: redaction_marker(v, key),
        input_schema=case.get("input_schema"),
        paths=list(case.get("secret_paths") or []),
    )
    redacted = redact_secrets(declared, key, input_schema=case.get("input_schema"))
    _record(file, case["name"], {"redacted": redacted})
    assert redacted == case["expect"]


# ---------------------------------------------------------------- invariants

INV_T0 = 1795597200000.0  # 2026-11-25T09:00:00.000Z


async def _replay_invariants(case: Doc) -> list[Doc]:
    clock = FakeClock(INV_T0)
    store = hitl.MemoryStore()
    ids = SequentialIds()
    gate = hitl.Gate(
        {"rules": {"everything": {"allow": "*"}}, "invariants": case["invariants"]},
        store=store,
        clock=clock,
        ids=ids,
        invariants=hitl.InvariantOptions(own_approvals=False),
    )
    first: dict[str, int] = {}
    for i, e in enumerate(case["trajectory_events"]):
        clock.set(parse_iso(e["started_at"]) if isinstance(e.get("started_at"), str) else INV_T0 + i * 1000)
        action: Doc = {"tool": str(e["tool_name"]), "args": e.get("args") or {}, "context": {"thread_id": "t"}}
        if isinstance(e.get("call_id"), str):
            action["call_id"] = e["call_id"]
        act = hitl.Action.model_validate(action)
        if e["type"] == "approval":
            tcid = e.get("tool_call_id")
            await record_approval(
                store,
                gate.policy.invariants,
                act,
                e["status"],
                now=clock.now(),
                ids=ids,
                options=HistoryOptions(),
                tool_call_id=tcid if isinstance(tcid, str) else None,
            )
        elif e["type"] == "tool_call":
            eid = e.get("id")
            auth = await gate.authorize(
                act, wait=False, key=f"event-{i}", tool_call_id=eid if isinstance(eid, str) else None
            )
            for rule in auth.decision.rules:
                if rule.startswith("invariant:") and rule[10:] not in first:
                    first[rule[10:]] = i
            if auth.granted:
                if e.get("error"):
                    await auth.failed(RuntimeError(str(e["error"])))
                else:
                    await auth.succeeded()
    verdicts: list[Doc] = []
    for inv in gate.policy.invariants:
        v: Doc = {"name": inv.name, "status": "fail" if inv.name in first else "pass"}
        if inv.name in first:
            v["first_violation"] = first[inv.name]
        verdicts.append(v)
    return verdicts


# Invariant vectors live only in core (core/spec/conformance/invariants); labels stay invariants/<name>.yaml.
CORE_ROOT = Path(__file__).resolve().parents[3] / "core" / "spec" / "conformance"


@pytest.mark.parametrize(("file", "doc", "case"), _cases("invariants", root=CORE_ROOT))
async def test_invariants(file: str, doc: Doc, case: Doc) -> None:
    verdicts = await _replay_invariants(case)
    _record(file, case["name"], {"verdicts": verdicts})
    assert verdicts == case["expect"]


@pytest.mark.parametrize(("file", "doc", "case"), _cases("invariants/invalid", root=CORE_ROOT))
def test_invariants_invalid(file: str, doc: Doc, case: Doc) -> None:
    with pytest.raises(SpecError) as err:
        parse_invariants(case["invariants"], at=["invariants"])
    issues = [
        {"path": x.path, "code": x.code, **({"suggestion": x.suggestion} if x.suggestion is not None else {})}
        for x in err.value.issues
    ]
    _record(file, f"invalid: {case['name']}", {"issues": issues})
    for want in case.get("issues") or []:
        assert want in issues


# ---------------------------------------------------------------- durable


class _Durable:
    name = "durable"

    async def deliver(self, request: object) -> str | None:
        return None


class _DurableAdapter:
    """Durable vectors through core's crash harness. The vectors name processes ``gate``; the harness calls them
    ``process``, and a new name is a crash of the previous one: a fresh Gate over the shared store and clock."""

    def __init__(self, policy: Doc) -> None:
        self._policy = policy
        self.clock = FakeClock("2026-11-25T10:00:00.000Z")
        self.store = hitl.MemoryStore()
        self.outcomes: list[Doc] = []
        self.final_doc: Doc = {}

    def reset(self) -> None:
        self.clock = FakeClock("2026-11-25T10:00:00.000Z")
        self.store = hitl.MemoryStore()
        self.outcomes = []

    def _gate(self) -> hitl.Gate:
        return hitl.Gate(self._policy, store=self.store, clock=self.clock, receipts=True, channels=[_Durable()])

    def process(self, name: str) -> hitl.Gate:
        return self._gate()

    def _done(self, out: Doc) -> Doc:
        self.outcomes.append(out)
        return out

    async def _advance(self, g: hitl.Gate, step: Mapping[str, Any]) -> Doc:
        self.clock.advance(parse_duration(str(step["by"])))
        return self._done({})

    async def _authorize(self, g: hitl.Gate, step: Mapping[str, Any]) -> Doc:
        key = step.get("key")
        adapter = step.get("adapter")
        bind = step.get("bind")
        a = await g.authorize(
            step["action"],
            wait=False,
            execution_key=key if isinstance(key, str) else None,
            adapter=adapter if isinstance(adapter, str) else None,
            bind_execution_key=bind if isinstance(bind, str) else None,
        )
        out: Doc = {"status": a.status, "consumed": a.consumed}
        if a.code:
            out["code"] = a.code
        if a.approval is not None:
            out["approval_id"] = a.approval.id
        return self._done(out)

    async def _respond(self, g: hitl.Gate, step: Mapping[str, Any]) -> Doc:
        aid = str(self.outcomes[step["approval_from"]].get("approval_id"))
        return self._done({"status": (await g.respond(aid, step["review"])).status})

    async def _settle(self, g: hitl.Gate, step: Mapping[str, Any]) -> Doc:
        try:
            s = await g.settle(
                str(step["key"]),
                ok=step.get("ok") is True,
                error_type=step["error_type"] if isinstance(step.get("error_type"), str) else None,
                tenant=step["tenant"] if isinstance(step.get("tenant"), str) else None,
            )
            return self._done({"changed": s.changed})
        except hitl.HitlError as e:
            return self._done({"error": e.code})

    async def _consume(self, g: hitl.Gate, step: Mapping[str, Any]) -> Doc:
        aid = str(self.outcomes[step["approval_from"]].get("approval_id"))
        tenant = step.get("tenant")
        try:
            a = await g.consume(aid, execution_key=str(step["key"]), tenant=tenant if isinstance(tenant, str) else None)
        except hitl.HitlError as e:
            return self._done({"error": e.code})
        out: Doc = {"status": a.status, "consumed": a.consumed}
        if a.code:
            out["code"] = a.code
        return self._done(out)

    async def _execution(self, g: hitl.Gate, step: Mapping[str, Any]) -> Doc:
        tenant = step.get("tenant")
        e = await g.execution(str(step["key"]), tenant=tenant if isinstance(tenant, str) else None)
        out: Doc = {"found": e is not None}
        if e is not None:
            out["settled"] = e.settled_at is not None
        return self._done(out)

    async def _sweep(self, g: hitl.Gate, step: Mapping[str, Any]) -> Doc:
        return self._done({"count": await g.sweep()})

    @property
    def ops(self) -> Mapping[str, Callable[[Any, Mapping[str, Any]], object]]:
        return {
            "advance": self._advance,
            "authorize": self._authorize,
            "consume": self._consume,
            "execution": self._execution,
            "respond": self._respond,
            "settle": self._settle,
            "sweep": self._sweep,
        }

    async def final(self) -> Doc:
        policy = self._gate().policy
        usage: Doc = {}
        for r in policy.rules:
            if r.limit is not None:
                usage[r.id] = await self.store.usage(f"-|{r.id}|*", r.limit.per_ms, self.clock.now())
        executed: list[Doc] = []
        async for rc in self.store.receipts.read():
            if rc["kind"] == "executed":
                entry: Doc = {"ok": rc["ok"], "execution_key": rc.get("execution_key")}
                if rc.get("error_type"):
                    entry["error_type"] = rc["error_type"]
                executed.append(entry)
        self.final_doc = {"usage": usage, "executed": executed}
        return self.final_doc


@pytest.mark.parametrize(("file", "doc", "case"), _cases("durable"))
async def test_durable(file: str, doc: Doc, case: Doc) -> None:
    scenario: Doc = {
        "name": case["name"],
        "steps": [
            {**({"process": str(st["gate"])} if "gate" in st else {}), **{k: v for k, v in st.items() if k != "gate"}}
            for st in case["steps"]
        ],
        "expect": case["expect"],
    }
    adapter = _DurableAdapter(doc["policy"])
    (result,) = await run_crash_scenarios({"cases": [scenario]}, adapter)
    steps = [{k: v for k, v in o.items() if k != "approval_id"} for o in adapter.outcomes]
    _record(file, case["name"], {"steps": steps, **adapter.final_doc})
    assert result.failures == ()
