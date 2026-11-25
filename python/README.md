# viewport-hitl

Human approval and policy gates before agent side effects. Declare in YAML what an agent may do alone, what needs a
person, and what it may never do. HITL enforces it at the tool boundary, asks the right people through the right
channel, survives restarts while it waits, binds every approval to the exact arguments that were approved, and writes
a tamper-evident receipt for all of it.

Status: in development (v0.1). Python >= 3.11. The TypeScript twin is `@viewportai/hitl`; both pass the same
conformance vectors.

```bash
pip install viewport-hitl            # extras: [slack] [postgres] [otel]
```

## 30 seconds

```python
from viewportai import hitl

gate = hitl.Gate("policies/refunds.yaml")

@gate
def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded ${amount} on {order_id}"

issue_refund("A-1001", 20)    # policy allows it: runs now
issue_refund("A-1002", 900)   # asks you in the terminal first; raises hitl.ActionDenied on no
```

```yaml
# policies/refunds.yaml
rules:
  refunds: { allow: issue_refund }
  large-refunds:
    ask: issue_refund
    when: { args: { amount: { gt: 50 } } }
    reason: Refunds over $50 need a human
```

The most restrictive matching rule wins (deny > ask > allow), so a broad allow can never mask a narrow deny. Anything
no rule mentions is denied. Sync functions stay sync, async functions stay async; `issue_refund.tool` is a core `Tool`
for any adapter.

## Production shape

```python
gate = hitl.Gate(
    store=hitl.sqlite(".viewport/hitl.sqlite"),            # or hitl.postgres(dsn): durable approvals, limits, grants
    channels=[hitl.slack(token=..., signing_secret=...)],  # referenced by name from YAML approvers
    receipts=".viewport/receipts.jsonl",                   # hash-chained audit log
)
app.mount("/hitl", gate.webhooks())                        # ASGI: Slack buttons, webhooks and signed links land here
```

Suspend instead of waiting (durable, any process can answer):

```python
auth = await gate.authorize(hitl.Action(tool="issue_refund", args={...}, call_id="toolu_1"), wait=False)
auth.status                                   # "pending"
await gate.respond(auth.approval.id, hitl.approve(by="slack:U01ABC"))
auth = await gate.authorize(same_action)      # "approved", consumed exactly once
```

## Testing

```python
def test_large_refund_needs_finance(approvals):          # pytest fixture from the plugin
    approvals.answer("approve")
    issue_refund("A-1002", 900)                            # the real, production-decorated function
    assert approvals.asked("issue_refund", args={"amount": {"gt": 50}})
```

`tests:` blocks in `policies/*.yaml` and `policies/*.test.yaml` run as pytest items (`pytest policies/`) and with
`viewport-hitl test`.

## CLI

`viewport-hitl check | explain | test | receipts verify | pending | approve | deny | init`

Docs: https://docs.getviewport.com/hitl
