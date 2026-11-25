# HITL conformance vectors

Language-neutral YAML that both implementations must pass with identical results. Each runner reads every
`<suite>/*.yaml` (files sorted by name), checks the vector's own `expect` blocks, and, when `HITL_CONFORMANCE_OUT`
is set, writes one JSON array of `{ file, case, ...result }` entries. `make conformance` (`scripts/conformance.mjs`)
diffs the TypeScript and Python arrays entry by entry. Runners: `ts/test/conformance.test.ts`,
`python/tests/test_conformance.py`.

Where a vector pins an exact value (signatures, receipt digests), the value was computed independently with
Python's standard library, not with either implementation.

## Suites

| Suite | Vector shape | Result fields written |
|---|---|---|
| `policy-eval/` | `policy` (one document or a list, merged in order) and `cases[]` of `{ name, action, facts?, options?, expect }`. `facts`: `usage` (by rule id), `grants`, `action_digest`. `options.default_timeout_ms` (default 3600000). `expect` is a subset of the decision: `effect`, `rules`, `requirements`, `reason`, `edits`, `on_timeout`, `timeout_ms`, `limited`, and `trace` (rule id to `match` / `no_match` / `unknown`) | `decision`: the full decision JSON, `trace[].why` included |
| `policy-invalid/` | `cases[]` of `{ name, policy, issues?: [{ path, code }], issues_contain_code? }`; loading must fail with `PolicyError` | `issues`: every `{ path, code }` |
| `digest/` | `cases[]` with `args` (RFC 8785 JCS and digest) and/or `action` + `bound_paths` (action digest). Optional `expect_args_jcs`, `expect_args_digest`, `expect_action_digest` | `args_jcs`, `args_digest`, `action_digest` |
| `lifecycle/` | `base: { approval, context }` and `cases[]` of `{ name, op, approval?, context?, review?, reason?, expect }`. `approval` and `context` shallow-merge over `base`. `op`: `review` (`applyReview` / `apply_review`), `expire` (`expireIfDue`), `cancel`. `context`: `now` (RFC 3339), `use_by_ms`, `approvers` (policy-style approver specs), `trusted`, `reviewer_identity`, `actor_identity`, `edit` (`{ args, digest, effect, requirements, reason }`, the gate's re-evaluation of edited args). `expect` keys are checked on the outcome first (`kind`, `decided`, `code`, `changed`), then on the resulting approval | `review`: `{ kind, decided?, code?, approval }`; `expire`/`cancel`: `{ changed, approval? }`. `approval` is `{ status, version, decided_by, decided_at, use_by, message, granted_digest, granted_args, requirements, reviews (ids) }` |
| `receipts/` | `chains[]` of `{ name, entries[] ({ id, at, entry }), expect_digests[], verify[] }`. Entries are sealed in order (`seq` from 1). `verify[]`: `{ name, mutate?: { seq, set, reseal? }, drop?: seq, anchor?, expect: { ok, count?, head_seq?, error_seq? } }` | `<chain>: digests` gives `digests`; each verify case gives `{ ok, count, head_seq, error_seq? }` |
| `signatures/` | `slack[]` (`secret`, `timestamp`, `body`, `expect_signature`, `verify[]` of `{ name, now (ms), signature?, expect }`), `standard_webhooks[]` (`secret`, `id`, `timestamp`, `body`, `expect_signature`, `verify[]`), `link_tokens[]` (`secret`, `claims`, `expect_token`, `verify[]` with optional `secret`). `expect` is `ok` or an error code (`hitl.signature_invalid`, `hitl.signature_stale`, `hitl.signature_missing`, `hitl.link_expired`) | `signature` / `token`, and `result` for each verify case |
| `invariants/` | `cases[]` of `{ name, invariants: [...], trajectory_events: [...], expect: [{ name, status, first_violation? }] }` (the filed core format, wrapped in `cases:`). Events are `tool_call` (`tool_name`, `call_id?`, `args?`, `error?`, `started_at?`) and `approval` (`tool_name`, `call_id`, `status`). HITL replays them in one thread scope with `ownApprovals: false`, feeding approval events into history and authorizing each tool call; the first denial naming `invariant:<name>` is its `first_violation`. `invalid/` holds `{ name, invariants, issues: [{ path, code }] }` | `verdicts` per case; `issues` for invalid documents |
| `durable/` | `policy` plus `cases[]` of `{ name, steps[], expect: { usage, executed } }`. Gates named by a letter share one store and one fake clock (start `2026-11-25T10:00:00Z`, receipts on, a no-op channel named `durable`); a new letter is a new process. Steps: `{ gate, do: authorize, action, key?, expect }` (always `wait: false`; `key` is the execution key), `{ gate, do: respond, approval_from: <step index>, review, expect }`, `{ gate, do: settle, key, ok, error_type?, expect: { changed } or { error: <code> } }`, `{ gate, do: sweep, expect: { count } }`, `{ do: advance, by: <Duration> }`. Final `usage` is each unpartitioned limit rule's usage now; `executed` lists the `executed` receipts in order (subset match) | `steps` (`status`, `consumed`, `code?`, `changed`, `count`, `error`), `usage`, `executed` (`ok`, `execution_key`, `error_type?`) |

Case names in the results: `cases[].name` as is; nested cases are `"<group>: <name>"` or `"<group>: <name> / <verify name>"`
(see the TypeScript runner for the exact strings).

## Rules both languages follow

- Action digests: `jcsDigest({ tool, args_digest, bound, actor_id?, resource?, tenant?, call_id | nonce? })`.
- Receipt digests: `"sha256:" + hex(sha256(canonical_json(entry without prev_digest and entry_digest) + (prev_digest ?? "")))`.
- Slack: `v0=` + hex HMAC-SHA256 over `v0:{timestamp}:{body}`; a timestamp more than 300 s from now is stale.
- Standard Webhooks: `v1,` + base64 HMAC-SHA256 over `{id}.{timestamp}.{body}`; a `whsec_` secret is base64 key bytes.
- Invariant windows: an earlier event counts when `now - per <= at <= now` (both ends inclusive). `same` is a path,
  a list, or a map `{ guarded path: earlier event path }`; a path that resolves nothing on either event never
  correlates (fail closed). An unresolved `limit.by` is a violation.
- Link tokens: `base64url(JCS(claims)) + "." + base64url(HMAC-SHA256(secret, "viewport-hitl-link." + payload))`,
  no padding; expired when `now_seconds >= exp`.
