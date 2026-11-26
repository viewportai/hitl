"""Review round 7, M7-1: the policy engine never prints a masked value (explain, policy tests, Policy.evaluate)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from viewportai import hitl
from viewportai.hitl._cli import Io, explain
from viewportai.hitl._cli import test as run_tests

if TYPE_CHECKING:
    from pathlib import Path

SECRET = "4111-1111-1111-111X"
PAY = f"""
secrets:
  "pay": ["$.args.card"]
approvers:
  finance: {{ channel: inbox }}
rules:
  base: {{ ask: pay, approver: finance }}
  probe: {{ deny: pay, when: {{ args: {{ card: {{ gt: 5 }} }} }} }}
  limit: {{ deny: pay, limit: {{ max: 1, per: 24h, by: $.args.card }} }}
tests:
  - action: {{ tool: pay, args: {{ card: "{SECRET}" }} }}
    expect: allow
"""


def _capture() -> tuple[list[str], Io]:
    lines: list[str] = []
    return lines, Io(out=lines.append, err=lines.append)


def _workspace(tmp_path: Path, policy: str) -> Path:
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "pay.yaml").write_text(policy)
    return tmp_path / "policies"


def test_explain_and_test_never_print_the_policys_declared_secret(tmp_path: Path) -> None:
    policies = _workspace(tmp_path, PAY)
    out, io = _capture()
    assert explain([str(policies)], tool="pay", args=json.dumps({"card": SECRET}), io=io) == 0
    assert "args.card: gt could not be decided on a string (value masked)" in "\n".join(out)
    assert "4111" not in "\n".join(out)
    tout, tio = _capture()
    assert run_tests([str(policies)], io=tio) == 1
    assert "4111" not in "\n".join(tout)


def test_explain_schema_masks_the_tool_schemas_declared_secrets_and_a_bad_schema_is_a_usage_error(
    tmp_path: Path,
) -> None:
    policies = _workspace(
        tmp_path,
        """
approvers: { finance: { channel: inbox } }
rules:
  probe: { ask: pay, approver: finance, when: { args: { code: { gt: 5 } } } }
""",
    )
    schema = tmp_path / "pay.schema.json"
    schema.write_text(json.dumps({"type": "object", "properties": {"code": {"type": "string", "writeOnly": True}}}))
    plain, pio = _capture()
    explain([str(policies)], tool="pay", args='{"code":"9876-5432"}', io=pio)
    assert "9876-5432" in "\n".join(plain)
    masked, mio = _capture()
    assert explain([str(policies)], tool="pay", args='{"code":"9876-5432"}', schema=str(schema), io=mio) == 0
    assert "9876" not in "\n".join(masked)
    schema.write_text("[]")
    assert explain([str(policies)], tool="pay", schema=str(schema), io=_capture()[1]) == 2


def test_policy_evaluate_masks_by_default_and_masked_none_opts_out() -> None:
    policy = hitl.Policy.from_object(
        {
            "secrets": {"pay": ["$.args.card"]},
            "approvers": {"finance": {"channel": "inbox"}},
            "rules": {"probe": {"ask": "pay", "approver": "finance", "when": {"args": {"card": {"gt": 5}}}}},
        }
    )
    action = {"tool": "pay", "args": {"card": SECRET}}
    assert "4111" not in policy.evaluate(action).reason
    assert SECRET in policy.evaluate(action, masked=None).reason
