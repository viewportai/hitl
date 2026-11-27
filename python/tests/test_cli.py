from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from viewportai import hitl
from viewportai.hitl import _cli as cli
from viewportai.hitl._postgres import PostgresStore

if TYPE_CHECKING:
    from pathlib import Path


class Capture:
    def __init__(self) -> None:
        self.out: list[str] = []
        self.err: list[str] = []
        self.io = cli.Io(out=self.out.append, err=self.err.append)


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "refunds.yaml").write_text(
        "approvers:\n  finance: { channel: terminal, on_timeout: allow }\n"
        "rules:\n  refunds: { allow: issue_refund }\n"
        "  large: { ask: issue_refund, when: { args: { amount: { gt: 50 } } }, approver: finance }\n"
        "tests:\n  - { action: { tool: issue_refund, args: { amount: 5 } }, expect: allow }\n"
    )
    (tmp_path / "policies" / "more.test.yaml").write_text(
        "- { action: { tool: issue_refund, args: { amount: 500 } }, expect: ask }\n"
    )
    return tmp_path


def test_check_and_explain(project: Path) -> None:
    c = Capture()
    assert cli.run(["check", "--channels", "slack"], c.io) == 1
    assert any("approver_unreachable" in e for e in c.err)
    c = Capture()
    tools = project / "tools.json"
    tools.write_text(json.dumps({"tools": ["issue_refund", {"name": "x", "input_schema": {}}]}))
    assert cli.run(["check", "--tools", str(tools)], c.io) == 0
    assert any("fail_open_timeout" in o for o in c.out) and "2 rules" in c.out[-1]
    c = Capture()
    assert (
        cli.run(
            [
                "explain",
                "--tool",
                "issue_refund",
                "--args",
                '{"amount": 900}',
                "--context",
                "env=prod",
                "--context",
                "n=1",
                "--actor",
                "user:1",
                "--tenant",
                "acme",
            ],
            c.io,
        )
        == 0
    )
    assert c.out[0].startswith("ASK by large")
    assert cli.run(["explain", "--tool", "x", "--context", "bad"], c.io) == 2
    (project / "policies" / "broken.yaml").write_text("rules: { r: { nope: x } }\n")
    assert (
        cli.run(["check"], c.io) == 1
        and cli.run(["explain", "--tool", "x"], c.io) == 1
        and cli.run(["test"], c.io) == 1
    )


def test_test_command(project: Path) -> None:
    c = Capture()
    assert cli.run(["test"], c.io) == 0
    assert c.out[-1] == "2 passed, 0 failed"
    (project / "policies" / "more.test.yaml").write_text("- { action: { tool: issue_refund }, expect: deny }\n")
    c = Capture()
    assert cli.run(["test", "policies", "policies/more.test.yaml"], c.io) == 1
    assert any("FAIL" in e for e in c.err)
    (project / "policies" / "more.test.yaml").write_text("- { action: {}, expect: deny }\n")
    assert cli.run(["test"], Capture().io) == 1
    (project / "policies" / "refunds.yaml").write_text("rules: { r: { allow: x } }\n")
    (project / "policies" / "more.test.yaml").unlink()
    c = Capture()
    assert cli.run(["test"], c.io) == 1 and "no policy tests" in c.err[-1]


def test_store_commands(project: Path) -> None:
    db = str(project / ".viewport" / "hitl.sqlite")
    gate = hitl.Gate("policies", store=hitl.sqlite(db), receipts=True, mode="suspend", channels=[_Noop()])
    a = gate.sync.authorize({"tool": "issue_refund", "args": {"amount": 900}, "call_id": "c1"})
    b = gate.sync.authorize({"tool": "issue_refund", "args": {"amount": 901}, "call_id": "c2"})
    assert a.approval is not None and b.approval is not None
    c = Capture()
    assert cli.run(["pending", "--store", db], c.io) == 0 and c.out[-1] == "2 pending"
    assert cli.run(["approve", a.approval.id, "--store", db, "--by", "terminal:dana", "--reason", "ok"], c.io) == 0
    assert "approved" in c.out[-1]
    assert cli.run(["deny", b.approval.id, "--store", db, "--message", "no"], c.io) == 0
    assert cli.run(["deny", b.approval.id, "--store", db], c.io) == 1
    assert cli.run(["approve", "apr_missing", "--store", db], c.io) == 1
    c = Capture()
    assert cli.run(["receipts", "verify", db], c.io) == 0 and c.out[-1].startswith("ok:")
    jsonl = project / "r.jsonl"
    assert cli.run(["receipts", "verify", str(jsonl)], c.io) == 1
    jsonl.write_text('{"seq": 2}\n')
    assert cli.run(["receipts", "verify", str(jsonl), "--anchor", "sha256:x"], c.io) == 1


class _Noop:
    name = "terminal"

    async def deliver(self, request: object) -> None:
        return None


def test_init(project: Path) -> None:
    tools = project / "tools.json"
    tools.write_text(json.dumps(["get_order", "mcp__shop__list_items", "issue_refund"]))
    c = Capture()
    assert cli.run(["init", "--tools", str(tools)], c.io) == 0
    assert 'allow: ["get_order", "mcp__shop__list_items"]' in c.out[0]
    out = project / "policies" / "starter.yaml"
    assert cli.run(["init", "--tools", str(tools), "--out", str(out)], c.io) == 0
    assert cli.run(["init", "--tools", str(tools), "--out", str(out)], c.io) == 1
    assert cli.run(["init", "--tools", str(tools), "--out", str(out), "--force"], c.io) == 0
    tools.write_text("{}")
    with pytest.raises(ValueError, match="expected a JSON array"):
        cli.run(["init", "--tools", str(tools)], c.io)


def test_help_errors_and_main(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    c = Capture()
    assert cli.run([], c.io) == 0 and "viewport-hitl <command>" in c.out[0]
    assert cli.run(["--help"], c.io) == 0
    assert cli.run(["frobnicate"], c.io) == 2
    assert cli.main(["explain"]) == 2
    assert "needs --tool" in capsys.readouterr().err
    assert cli.main(["receipts", "check"]) == 2
    import sys

    sys.argv = ["viewport-hitl", "help"]
    with pytest.raises(SystemExit) as e:
        cli.main()
    assert e.value.code == 0
    assert cli.cli_identity().startswith("terminal:")
    assert isinstance(cli.open_store("postgres://localhost/none"), PostgresStore)


def test_explain_usage(project: Path) -> None:
    (project / "policies" / "refunds.yaml").write_text(
        "rules:\n  r: { allow: send }\n  rate: { ask: send, limit: { max: 3, per: 1h } }\n"
    )
    c = Capture()
    assert cli.run(["explain", "--tool", "send"], c.io) == 0
    assert c.out[0].startswith("ALLOW"), "limit rules start from zero usage offline"
    c = Capture()
    assert cli.run(["explain", "--tool", "send", "--usage", "rate=3"], c.io) == 0
    assert c.out[0].startswith("ASK by rate")
    assert cli.run(["explain", "--tool", "send", "--usage", "rate"], c.io) == 2
    assert cli.run(["explain", "--tool", "send", "--usage", "rate=x"], c.io) == 2
    c = Capture()
    assert cli.run(["explain", "--tool", "send", "--usage", "rte=3"], c.io) == 2
    assert c.err == ['--usage rte: no limit rule named "rte". Did you mean "rate"?']
    c = Capture()
    assert cli.run(["explain", "--tool", "send", "--usage", "r=3"], c.io) == 2, "a rule without a limit is refused"
    assert c.err == ['--usage r: no limit rule named "r" (limit rules: rate)']
    (project / "policies" / "refunds.yaml").write_text("rules:\n  r: { allow: send }\n")
    c = Capture()
    assert cli.run(["explain", "--tool", "send", "--usage", "rate=1"], c.io) == 2
    assert c.err == ['--usage rate: no limit rule named "rate" (the policy has no limit rules)']
