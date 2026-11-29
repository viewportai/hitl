# Untyped data in tests (specs are untyped policy documents):
# unknown-type reports are off, every other strict check stays on.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false
# pyright: reportUnknownVariableType=false, reportUnknownLambdaType=false

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from viewportai import hitl
from viewportai.hitl.policy import ToolSpec, normalize_document
from viewportai.hitl.testing import decide

if TYPE_CHECKING:
    from pathlib import Path


def issues(spec: Any) -> list[tuple[str, str]]:
    with pytest.raises(hitl.PolicyError) as e:
        hitl.Policy.from_object(spec)
    return [(i.path, i.code) for i in e.value.issues]


@pytest.mark.parametrize(
    ("spec", "want"),
    [
        ("nope", ("", "type")),
        ({"version": 2}, ("version", "version")),
        ({"default": "maybe"}, ("default", "enum")),
        ({"approvers": []}, ("approvers", "type")),
        ({"approvers": {"a": "x"}}, ("approvers.a", "type")),
        ({"approvers": {"a": {}}}, ("approvers.a.channel", "required")),
        ({"approvers": {"a b": {"channel": "x"}}}, ('approvers["a b"]', "name_invalid")),
        ({"approvers": {"a": {"channel": "x", "to": 1}}}, ("approvers.a.to", "type")),
        ({"approvers": {"a": {"channel": "x", "to": "$..x"}}}, ("approvers.a.to", "path_invalid")),
        ({"approvers": {"a": {"channel": "x", "members": ["nocolon"]}}}, ("approvers.a.members", "type")),
        ({"approvers": {"a": {"channel": "x", "quorum": 0}}}, ("approvers.a.quorum", "type")),
        ({"approvers": {"a": {"channel": "x", "on_timeout": "maybe"}}}, ("approvers.a.on_timeout", "enum")),
        ({"approvers": {"a": {"channel": "x", "self_approval": "yes"}}}, ("approvers.a.self_approval", "type")),
        ({"approvers": {"a": {"channel": "x", "escalate": 1}}}, ("approvers.a.escalate", "type")),
        ({"approvers": {"a": {"channel": "x", "escalate": "ghost"}}}, ("approvers.a.escalate", "unknown_approver")),
        ({"risk": "x"}, ("risk", "type")),
        ({"rules": []}, ("rules", "type")),
        ({"rules": {"r": 1}}, ("rules.r", "type")),
        ({"rules": {"r": {"allow": []}}}, ("rules.r.allow", "type")),
        ({"rules": {"r": {"ask": "x", "limit": 1}}}, ("rules.r.limit", "type")),
        ({"rules": {"r": {"ask": "x", "limit": {"max": -1, "per": "1h"}}}}, ("rules.r.limit.max", "type")),
        ({"rules": {"r": {"ask": "x", "limit": {"max": 1}}}}, ("rules.r.limit.per", "required")),
        (
            {"rules": {"r": {"ask": "x", "limit": {"max": 1, "per": "1h", "by": "$["}}}},
            ("rules.r.limit.by", "path_invalid"),
        ),
        (
            {"rules": {"r": {"ask": "x", "limit": {"max": 1, "per": "1h", "unit": "eur"}}}},
            ("rules.r.limit.unit", "enum"),
        ),
        ({"rules": {"r": {"ask": "x", "reason": 1}}}, ("rules.r.reason", "type")),
        ({"rules": {"r": {"ask": "x", "edits": "yes"}}}, ("rules.r.edits", "type")),
        ({"rules": {"r": {"ask": "x", "on_timeout": "maybe"}}}, ("rules.r.on_timeout", "enum")),
        ({"rules": {"r": {"ask": "x", "when": {"args": {"gt": 1, "x": 2}}}}}, ("rules.r.when.args.x", "mixed_keys")),
        ({"tests": {}}, ("tests", "type")),
        ({"tests": [1]}, ("tests[0]", "type")),
        ({"tests": [{"action": {}, "expect": "allow"}]}, ("tests[0].action", "type")),
        ({"tests": [{"action": {"tool": "x"}, "expect": "maybe"}]}, ("tests[0].expect", "type")),
        ({"tests": [{"action": {"tool": "x"}, "expect": "allow", "facts": 1}]}, ("tests[0].facts", "type")),
        (
            {"tests": [{"action": {"tool": "x"}, "expect": {"effect": "allow", "rulez": []}}]},
            ("tests[0].expect.rulez", "unknown_key"),
        ),
    ],
)
def test_invalid_policies(spec: Any, want: tuple[str, str]) -> None:
    assert want in issues(spec)


def test_merge_rules_digest_and_overlays(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(
        "default: ask\napprovers:\n  finance: { channel: slack, timeout: 4h, members: ['slack:U1'], quorum: 2,"
        " on_timeout: deny, self_approval: false, escalate: finance }\n"
        "rules:\n  r1: { allow: 'lookup_*' }\n"
        "tests:\n  - { action: { tool: lookup_x }, expect: allow }\n"
        "  - { name: wrong, action: { tool: other }, expect: { effect: allow, rules: [x], approvers: [y] } }\n"
    )
    (tmp_path / "b.test.yaml").write_text("- { action: { tool: lookup_y }, expect: allow }\n")
    tenants = tmp_path / "tenants" / "acme"
    tenants.mkdir(parents=True)
    (tenants / "t.yaml").write_text("rules:\n  acme-no-lookups: { deny: 'lookup_*' }\n")
    (tmp_path / "tenants" / "README").write_text("not a folder")
    policy = hitl.Policy.load(tmp_path)
    assert policy.default == "ask" and len(policy.rules) == 2 and policy.files[0].endswith("a.yaml")
    assert policy.evaluate({"tool": "lookup_x"}).allowed
    assert policy.evaluate({"tool": "lookup_x", "tenant": "acme"}).denied
    assert "only for tenant acme" in policy.evaluate({"tool": "lookup_x"}).explain()
    results = hitl.run_policy_tests(policy)
    assert [r.passed for r in results] == [True, False]
    assert len(results[1].failures) == 3 and results[1].file is not None
    with pytest.raises(hitl.PolicyError) as dup:
        hitl.Policy.load([tmp_path / "a.yaml", tmp_path / "a.yaml"])
    assert {i.code for i in dup.value.issues} == {"duplicate_rule", "duplicate_approver"}
    with pytest.raises(hitl.PolicyError):
        hitl.Policy.load(tmp_path / "missing")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(hitl.PolicyError):
        hitl.Policy.load(empty)
    with pytest.raises(hitl.PolicyError) as overlay:
        normalize_document({"default": "allow", "rules": {"r": {"allow": "x"}}}, tenant="acme")
    assert {i.code for i in overlay.value.issues} == {"overlay_default", "overlay_allow"}
    assert "Policy(" in repr(policy)
    with pytest.raises(hitl.HitlError):
        hitl.Policy.resolve(42)  # type: ignore[arg-type]
    assert hitl.Policy.resolve([str(tmp_path / "a.yaml")]).rules[0].id == "r1"


def test_operator_names_core_does_not_know_fail_at_load_with_file_line_and_path(tmp_path: Path) -> None:
    f = tmp_path / "pay.yaml"
    f.write_text("rules:\n  big:\n    ask: pay\n    when:\n      args:\n        amount: { greater: 5 }\n")
    with pytest.raises(hitl.PolicyError) as e:
        hitl.Policy.load(f)
    [i] = e.value.issues
    assert (i.path, i.code, i.suggestion, i.file, i.line) == (
        "rules.big.when.args.amount.greater",
        "unknown_operator",
        "gt",
        str(f),
        6,
    )


def test_ordinary_field_names_are_left_alone_and_fields_matches_a_field_named_like_an_operator() -> None:
    p = hitl.Policy.from_object(
        {
            "rules": {
                "a": {"allow": "x", "when": {"args": {"limits": {"max": 5, "min": 1}, "in": "eu"}}},
                "b": {"allow": "y", "when": {"args": {"fields": {"greater": 5}}}},
            }
        }
    )
    assert p.evaluate({"tool": "x", "args": {"limits": {"max": 5, "min": 1}, "in": "eu"}}).effect == "allow"
    assert p.evaluate({"tool": "y", "args": {"greater": 5}}).effect == "allow"


def test_yaml_issues_carry_locations() -> None:
    with pytest.raises(hitl.PolicyError) as e:
        hitl.Policy.parse("rules:\n  r:\n    allow: x\n    wehn: {}\n", file="p.yaml")
    i = e.value.issues[0]
    assert (i.file, i.line, i.code, i.suggestion) == ("p.yaml", 4, "unknown_key", "when")
    with pytest.raises(hitl.PolicyError) as m:
        hitl.Policy.parse("rules:\n  r:\n    ask: x\n    when: { args: { judge: { rubric: x } } }\n", file="p.yaml")
    assert m.value.issues[0].code == "operator_not_allowed"


def test_bound_paths_and_explain() -> None:
    policy = hitl.Policy.from_object(
        {
            "rules": {
                "a": {"ask": "x", "when": {"context": {"env": "prod"}, "actor": {"fields": {"team": "a"}}}},
                "b": {"ask": "y", "when": {"any_of": [{"context": {"x": 1}}]}},
                "c": {
                    "ask": "z",
                    "limit": {"max": 1, "per": "1h", "by": "$.context.region"},
                    "unless": {"context": "x"},
                },
                "d": {"ask": "w", "when": {"fields": {"context": {"k": 1}}}},
                "e": {"ask": "v", "when": {"actor": {"fields": {"role": "x"}}}},
            }
        }
    )
    assert policy.bound_paths == ("actor", "context")
    d = policy.evaluate({"tool": "x", "context": {"env": "prod"}, "actor": {"id": "u", "team": "a"}})
    text = d.explain()
    assert text.startswith("ASK by a") and "needs: default x1 (a)" in text
    assert decide({"x": "deny"}, {"tool": "x"}).denied


def test_limit_partition_and_amounts() -> None:
    policy = hitl.Policy.from_object(
        {"rules": {"r": {"ask": "x", "limit": {"sum": "$.args.n", "max": 10, "per": "1h", "by": "$.args.who"}}}}
    )
    from viewportai.hitl.policy._evaluate import limit_amount, limit_partition

    rule = policy.rules[0]
    a = hitl.Action(tool="x", args={"n": 3, "who": {"id": 1}})
    assert limit_amount(rule, a) == 3 and limit_partition(rule, a) == '{"id":1}'
    assert limit_partition(rule, hitl.Action(tool="x", args={})) == "-"
    assert limit_amount(policy.rules[0], hitl.Action(tool="x", args={"n": -1})) is None
    assert policy.evaluate({"tool": "x", "args": {"n": 20}}, {"usage": {"r": 0}}).trace[0].why.startswith("over limit")


def test_lint() -> None:
    policy = hitl.Policy.from_object(
        {
            "default": "allow",
            "approvers": {"slow": {"channel": "slack", "on_timeout": "allow"}, "ops": {"channel": "email"}},
            "rules": {
                "reads": {"allow": ["lookup_a", "lookup_*"]},
                "nope": {"deny": "*"},
                "veto": {"ask": "x", "on_timeout": "allow", "approver": "slow"},
                "who": {"ask": "y", "approver": ["ops", "default"]},
                "dead": {"ask": "send", "when": {"args": {"amount": {"gt": 1}}}},
            },
        }
    )
    tools = [ToolSpec("send", {"properties": {"to": {}}}), ToolSpec("untouched")]
    codes = [(f.code, f.path) for f in hitl.lint_policy(policy, channels=["slack"], tools=tools)]
    assert ("default_allow", "default") in codes
    assert ("allow_shadowed", "rules.reads") in codes
    assert ("fail_open_timeout", "rules.veto.on_timeout") in codes
    assert ("fail_open_timeout", "approvers.slow.on_timeout") in codes
    assert ("approver_unreachable", "rules.who.approver") in codes
    assert ("dead_path", "rules.dead.when") in codes
    assert ("tool_uncovered", "rules") not in codes  # "*" covers everything
    bare = hitl.Policy.from_object({"rules": {"r": {"allow": "a"}}})
    assert [f.code for f in hitl.lint_policy(bare, tools=[ToolSpec("b")])] == ["tool_uncovered"]
    assert hitl.lint_policy(bare, channels=[]) == []


def test_pytest_plugin_collects_policy_tests(pytester: pytest.Pytester) -> None:
    pytester.makeconftest('pytest_plugins = ["viewportai.hitl.pytest_plugin"]')
    pytester.makeini("[pytest]\nasyncio_default_fixture_loop_scope = function\n")
    pol = pytester.mkdir("policies")
    (pol / "refunds.yaml").write_text(
        "rules:\n  refunds: { allow: issue_refund }\n"
        "tests:\n  - { name: small, action: { tool: issue_refund }, expect: allow }\n"
        "  - { action: { tool: other }, expect: allow }\n"
    )
    (pol / "extra.test.yaml").write_text("tests:\n  - { action: { tool: issue_refund }, expect: allow }\n")
    (pol / "plain.yaml").write_text("rules:\n  r2: { deny: x }\n")
    pytester.makepyfile(
        test_fixture="""
from viewportai import hitl

gate = hitl.Gate({"x": "ask"})

def test_uses_fixture(approvals):
    approvals.answer("deny")
    assert gate.sync.authorize({"tool": "x"}).status == "denied"
    assert approvals.denied("x")
"""
    )
    result = pytester.runpytest("-p", "no:viewport_hitl", "-p", "no:cacheprovider")
    result.assert_outcomes(passed=3, failed=1)
    result.stdout.fnmatch_lines(["*policy test failed*", "*effect: expected allow, got deny*"])


def _plugin_project(pytester: pytest.Pytester) -> Path:
    pytester.makeconftest('pytest_plugins = ["viewportai.hitl.pytest_plugin"]')
    pytester.makeini("[pytest]\nasyncio_default_fixture_loop_scope = function\n")
    pytester.makepyfile(test_real="def test_real():\n    assert True\n")
    return pytester.mkdir("infra") / "policies"


def test_pytest_plugin_leaves_other_policies_folders_alone(pytester: pytest.Pytester) -> None:
    pol = _plugin_project(pytester)
    pol.mkdir()
    (pol / "network.yaml").write_text("spec: {tests: []}\n")
    (pol / "gatekeeper.yaml").write_text("apiVersion: v1\nkind: Constraint\ntests:\n  - name: t\n")
    (pol / "opa.test.yaml").write_text("cases: [1, 2]\n")
    (pol / "broken.yaml").write_text("tests: [unclosed\n")
    result = pytester.runpytest("-p", "no:viewport_hitl", "-p", "no:cacheprovider")
    result.assert_outcomes(passed=1)


def test_pytest_plugin_still_errors_on_a_broken_hitl_policy(pytester: pytest.Pytester) -> None:
    pol = _plugin_project(pytester)
    pol.mkdir()
    (pol / "refunds.yaml").write_text(
        "rules:\n  refunds: { allow: issue_refund, wehn: {} }\ntests:\n  - { action: { tool: x }, expect: allow }\n"
    )
    result = pytester.runpytest("-p", "no:viewport_hitl", "-p", "no:cacheprovider")
    assert result.ret != 0
    result.stdout.fnmatch_lines(["*PolicyError*"])


def test_suggestions_render_once() -> None:
    for policy, hint in (
        ({"rules": {"r": {"allow": "x", "wehn": {}}}}, '. Did you mean "when"?'),
        (
            {"rules": {"r": {"ask": "x", "approver": "finanse"}}, "approvers": {"finance": {"channel": "slack"}}},
            '. Did you mean "finance"?',
        ),
    ):
        with pytest.raises(hitl.PolicyError) as e:
            hitl.Gate(policy)
        assert str(e.value).count("Did you mean") == 1 and str(e.value).endswith(hint)


async def test_strings_are_never_read_as_json() -> None:
    """Owner decision (core 38cd12d): a string arg is a string, so a model cannot pass ``'{"amount": 5}'`` to satisfy
    a ``json_schema`` or ``jsonpath`` condition on an object. Policy conditions and invariant selectors compile that
    way."""
    object_payload = {"json_schema": {"type": "object", "properties": {"amount": {"type": "integer", "maximum": 100}}}}
    policy = hitl.Policy.from_object(
        {"rules": {"small": {"allow": "pay", "when": {"args": {"payload": object_payload}}}}}
    )
    as_object = policy.evaluate({"tool": "pay", "args": {"payload": {"amount": 10}}}, hitl.Facts())
    as_string = policy.evaluate({"tool": "pay", "args": {"payload": '{"amount": 10}'}}, hitl.Facts())
    assert as_object.effect == "allow"
    assert as_string.effect == "deny", "a JSON string never satisfies an object condition"
    by_path = hitl.Policy.from_object(
        {"rules": {"small": {"allow": "pay", "when": {"args": {"payload": {"jsonpath": {"$.amount": {"lt": 100}}}}}}}}
    )
    assert by_path.evaluate({"tool": "pay", "args": {"payload": '{"amount": 10}'}}, hitl.Facts()).effect == "deny"

    gate = hitl.Gate(
        {
            "rules": {"all": {"allow": "*"}},
            "invariants": [
                {
                    "name": "only objects",
                    "each": {"tool": "pay"},
                    "after": {"tool": "ok", "args": {"p": object_payload}},
                }
            ],
        }
    )
    ok = await gate.authorize({"tool": "ok", "args": {"p": {"amount": 10}}, "context": {"thread_id": "t"}})
    await ok.succeeded()
    assert (await gate.authorize({"tool": "pay", "context": {"thread_id": "t"}})).granted, "an object satisfies it"
    other = await gate.authorize({"tool": "ok", "args": {"p": '{"amount": 10}'}, "context": {"thread_id": "u"}})
    await other.succeeded()
    # The earlier call carried a JSON string, which never satisfies the object selector.
    assert not (await gate.authorize({"tool": "pay", "context": {"thread_id": "u"}})).granted


def _model_routed(to: str) -> list[hitl.LintFinding]:
    policy = hitl.Policy.from_object(
        {
            "approvers": {"ops": {"channel": "slack", "members": ["slack:U1"], "to": to}},
            "rules": {"r": {"ask": "x", "approver": "ops"}},
        }
    )
    return [f for f in hitl.lint_policy(policy) if f.code == "model_routed_approver"]


def test_lint_warns_when_approval_routing_reads_the_args() -> None:
    for to in ("$.args.notify_channel", "$['args'].c", '$[ "args" ].c', "$.*.c", "$[ * ].c", "$.args"):
        [f] = _model_routed(to)
        assert (f.level, f.path, f.message) == (
            "warning",
            "approvers.ops.to",
            "approval routing reads model-written args; route from context instead",
        ), to


def test_lint_stays_quiet_for_a_fixed_destination_or_a_context_path() -> None:
    for to in ("#ops", "$.context.team_channel", "$.argsx", "$.args\n"):
        assert _model_routed(to) == [], to
