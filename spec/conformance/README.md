# HITL conformance vectors

Language-neutral YAML that both implementations must pass with identical results. Each runner reads every
`<suite>/*.yaml` (files sorted by name), checks the vector's own `expect` blocks, and, when `HITL_CONFORMANCE_OUT`
is set, writes one JSON array of `{ file, case, ...result }` entries. `make conformance` (`scripts/conformance.mjs`)
diffs the TypeScript and Python arrays entry by entry. Runners: `ts/test/conformance.test.ts`,
`python/tests/test_conformance.py`.

Where a vector pins an exact value (signatures, receipt digests), the value was computed independently with
Python's standard library, not with either implementation.

**String encoding.** Any string anywhere in a vector may be written as `{ "concat": ["part", "part", ...] }` (an
object whose only key is `concat`, holding a list of strings); runners replace it with the parts joined before using
the vector. Credential-shaped test values (AWS keys, `sk-...`, `Token <40 hex>`, JWTs, PEM private keys...) are always
written this way, with no part matching a secret scanner, so no tracked file holds such a literal.
`generators/redact_vectors.py` emits it for every value that matches its `SCAN` pattern.

## Suites

| Suite | Vector shape | Result fields written |
|---|---|---|
| `policy-eval/` | `policy` (one document or a list, merged in order), optional `overlays: { <tenant>: document or list }` loaded as tenant overlays, and `cases[]` of `{ name, action, facts?, options?, expect }`. `facts`: `usage` (by rule id), `grants`, `action_digest`. `options.default_timeout_ms` (default 3600000). `expect` is a subset of the decision: `effect`, `rules`, `requirements`, `reason`, `edits`, `on_timeout`, `timeout_ms`, `limited`, and `trace` (rule id to `match` / `no_match` / `unknown`) | `decision`: the full decision JSON, `trace[].why` included |
| `policy-invalid/` | `cases[]` of `{ name, policy, overlays?, issues?: [{ path, code }], issues_contain_code? }`; loading must fail with `PolicyError` | `issues`: every `{ path, code }` |
| `digest/` | `cases[]` with `args` or `args_json` (JSON text, for values YAML refuses) (RFC 8785 JCS and digest) and/or `action` + `bound_paths` (action digest). Optional `expect_args_jcs`, `expect_args_digest`, `expect_action_digest`, `expect_error` (`hitl.invalid_args`: an integer-valued number beyond +/-(2^53 - 1) anywhere in args) | `args_jcs`, `args_digest`, `action_digest`, or `error` |
| `lifecycle/` | `base: { approval, context }` and `cases[]` of `{ name, op, approval?, context?, review?, reason?, expect }`. `approval` and `context` shallow-merge over `base`. `op`: `review` (`applyReview` / `apply_review`), `expire` (`expireIfDue`), `cancel`. `context`: `now` (RFC 3339), `use_by_ms`, `approvers` (policy-style approver specs), `default_channel` (the channel of the implicit `default` approver), `trusted`, `reviewer_identity`, `actor_identity`, `edit` (`{ args, digest, effect, requirements, reason }`, the gate's re-evaluation of edited args). `expect` keys are checked on the outcome first (`kind`, `decided`, `code`, `changed`), then on the resulting approval | `review`: `{ kind, decided?, code?, approval }`; `expire`/`cancel`: `{ changed, approval? }`. `approval` is `{ status, version, decided_by, decided_at, use_by, message, granted_digest, granted_args, requirements, reviews (ids) }` |
| `receipts/` | `chains[]` of `{ name, entries[] ({ id, at, entry }), expect_digests[], verify[] }`. Entries are sealed in order (`seq` from 1). `verify[]`: `{ name, mutate?: { seq, set, reseal? }, drop?: seq, anchor?, expect: { ok, count?, head_seq?, error_seq? } }` | `<chain>: digests` gives `digests`; each verify case gives `{ ok, count, head_seq, error_seq? }` |
| `signatures/` | `slack[]` (`secret`, `timestamp`, `body`, `expect_signature`, `verify[]` of `{ name, now (ms), signature?, expect }`), `standard_webhooks[]` (`secret`, `id`, `timestamp`, `body`, `expect_signature`, `verify[]`), `link_tokens[]` (`secret`, `claims`, `expect_token`, `verify[]` with optional `secret`), `status_requests[]` (`secret`, `id`, `timestamp`, `approval_id`, `expect_payload`, `expect_signature`: the HMAC status read), `ed25519_webhooks[]` (`public_key` as `whpk_<base64>`, `id`, `timestamp`, `payload`, `verify[]` of `{ name, now, signature, expect }`; verify only). `expect` is `ok` or an error code (`hitl.signature_invalid`, `hitl.signature_stale`, `hitl.signature_missing`, `hitl.link_expired`) | `signature` / `token` (`payload` too for status requests), and `result` for each verify case |
| `invariants/` | Owned by core: `core/spec/conformance/invariants/` (the shared `invariant/v1` suite for Evals and HITL). HITL runners replay those files (`cases[]` of `{ name, invariants, trajectory_events, expect }`) in one thread scope with `ownApprovals: false`, feeding approval events into history and authorizing each tool call; the first denial naming `invariant:<name>` is its `first_violation`. `invalid/` holds `{ name, invariants, issues: [{ path, code }] }`. Result `file` labels stay `invariants/<file>` | `verdicts` per case; `issues` for invalid documents |
| `redact/` | `keys` (exact secret keys, compared lowercased with `-` as `_`), `suffixes` (key suffixes) and `cases[]` of `{ name, args, input_schema?, expect }`: the default redaction of `args` (with `input_schema`, suffixes match only declared keys; under a secret key only a string with no whitespace of at most 512 code points, a number or a boolean is masked) (reviews M3, N4, R1; `key` is the fixed redaction key; masks are `[redacted hmac:<first 12 hex of HMAC-SHA256(key, value)>]`; generated by the independent stdlib reference `generators/redact_vectors.py`: `python3 -I spec/conformance/generators/redact_vectors.py spec/conformance/redact/default.yaml`) | `redacted` |
| `durable/` | `policy` plus `cases[]` of `{ name, steps[], expect: { usage, executed } }`. Gates named by a letter share one store and one fake clock (start `2026-11-25T10:00:00Z`, receipts on, a no-op channel named `durable`); a new letter is a new process. Steps: `{ gate, do: authorize, action, key?, adapter?, expect }` (always `wait: false`; `key` is a host-passed, re-entrant execution key; `adapter` makes the gate derive a leased key `<adapter>:-:<call_id>:<digest>`; the gate's `executionLease` is the default 5m), `{ gate, do: respond, approval_from: <step index>, review, expect }`, `{ gate, do: settle, key, ok, error_type?, expect: { changed } or { error: <code> } }`, `{ gate, do: sweep, expect: { count } }`, `{ do: advance, by: <Duration> }`, `{ gate, do: consume, approval_from, key, tenant?, expect }` (consume by approval id), `{ gate, do: execution, key, tenant?, expect: { found, settled? } }` (read an execution). `authorize` also takes `bind` (bind the approval to that execution key) and `key: call_id` (the action's call id is the key, bound); `settle` takes `tenant`. Final `usage` is each unpartitioned limit rule's usage now; `executed` lists the `executed` receipts in order (subset match) | `steps` (`status`, `consumed`, `code?`, `changed`, `count`, `error`), `usage`, `executed` (`ok`, `execution_key`, `error_type?`) |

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
- Reviewer identities count for an approver on channel C when (no `members` list) the identity's channel is C:
  `webhook:<channel>:<by>` is channel `<channel>`; any other `<namespace>:...` is `<namespace>` (`console:dana` is
  `console`); an id with no namespace never counts by channel. `webhook:<channel>:` with an empty last segment is
  still channel `<channel>`, never `webhook`.
- A review names a reviewer only when the part of `by` after its namespace (after `webhook:<channel>:` for a webhook
  id, else after the first `:`, else all of it) is non-empty and not only whitespace, and `by` has no control
  character (U+0000-U+001F, U+007F-U+009F). Otherwise the lifecycle rejects it, right after the digest check, with
  `hitl.bad_request` and "by must name the reviewer"; inbound channels answer 400 with
  `hitl.bad_request: by must name the reviewer`.
- Status reads (Console H7): `GET <channel>/approvals/<approval_id>` is signed like a webhook over the payload
  `GET approvals/<approval_id>` (no body); the status answer is signed over its raw body.
- Ed25519 (Standard Webhooks `v1a`): `v1a,` + base64 Ed25519 signature over `{id}.{timestamp}.{payload}`; public
  keys are `whpk_` + base64 of the 32 raw bytes (base64url accepted). `v1,` entries never satisfy an Ed25519 check.
- Console channel messages carry `type`: `approval.requested` and `approval.decided` (gate to Console, HMAC with
  the delivery secret), `approval.review` (Console to gate, Ed25519: `data { approval_id, answer, by, digest,
  reason?, message?, edited_args? }`, recorded as `console:<by>` with review id `console:<webhook-id>`),
  `approval.status` (both directions; Console's answer carries `data { approval_id, reviews: [{ id, answer, by,
  digest, ... }] }`, Ed25519-signed; the gate's answer carries the status document, HMAC-signed).
- Link tokens: `base64url(JCS(claims)) + "." + base64url(HMAC-SHA256(secret, "viewport-hitl-link." + payload))`,
  no padding; expired when `now_seconds >= exp`.
