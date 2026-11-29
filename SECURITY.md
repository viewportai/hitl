# Security policy

`@viewportai/hitl` and `viewport-hitl` put policy and human approval between an agent and its side effects. We
treat anything that lets an action run without a valid approval as a security issue: approval bypasses, replay of
approvals, a mismatch between approved and executed arguments, races on decisions, spoofed Slack or webhook
callbacks, and any path that fails open (errors, timeouts or unknown results that allow).

## Reporting a vulnerability

Please do not open a public issue.

Report it privately through GitHub: open the **Security** tab of
[github.com/viewportai/hitl](https://github.com/viewportai/hitl/security) and choose **Report a vulnerability**.
If you can't use GitHub, email **hello@getviewport.com** with "security" in the subject.

Include what you can: the affected version or commit, a description, steps or a proof of concept, and the impact
you see. We acknowledge reports within 3 business days and keep you updated until a fix ships. We credit
reporters in the release notes unless you prefer otherwise.

## Supported versions

Security fixes land on the latest minor release.

## Scope

In scope: both packages (policy engine, gate, approval lifecycle, stores, channels and their signature
verification, receipts, adapters, CLI) and the schemas in `spec/`. Out of scope: vulnerabilities in the agent
frameworks themselves, and deployments that disable verification on purpose (for example `trust_resume`).

Path conditions in policies use core's path glob semantics: lexical normalization, `..` above the root or a NUL is
indeterminate (fails closed), and no symlink resolution. A tool that touches the filesystem should resolve and
re-check the real path itself; a policy sees the path the agent passed.

## Known limits in 0.1.0

Documented behavior of v0.1 that matters for security. Each is a design limit, not an open bug.

- **Receipts are not signed.** Digests are unkeyed SHA-256: anyone who can write the receipts can recompute the chain or
  cut its tail, and `--anchor` proves only the prefix up to a head pinned elsewhere. Signed checkpoints are planned for
  v0.2. See [Receipts](docs/concepts/receipts.mdx#what-verification-proves).
- **Store access is full approval authority.** `viewport-hitl approve --by` accepts any identity, and the store holds
  every approval. Protect the store and its credentials like a credential. See [CLI](docs/reference/cli.mdx).
- **An approver without `members` is open.** Anyone who can answer on that channel counts as that approver;
  `viewport-hitl check` warns (`open_approver`). See [Policy schema](docs/reference/policy.mdx).
- **Self-approval needs identities.** Without an `identities` resolver the check compares raw ids only, so a person
  with differently named ids on two channels is not recognized as the actor.
- **Terminal input without a file descriptor.** When the terminal channel reads a stream that is not a file
  descriptor, it cannot drain typed-ahead input, so a line a descheduled thread held across the start of a prompt may
  count as the answer to the request on screen.
- **Late keystrokes in the TypeScript terminal.** On an overloaded machine, keystrokes delivered more than 1 s late
  count as the answer to the request on screen.
- **Webhook answers use the outbound secret by default.** Unless the webhook channel gets a separate
  `inbound_secret` / `inboundSecret`, whoever receives the gate's webhook requests holds the secret that signs answers.
  Set an inbound secret so a receiver cannot approve. See [Channels](docs/concepts/channels.mdx).
- **Passwords with spaces are shown unless declared.** Heuristic masking hides token-shaped values under secret keys;
  a `password` value with spaces that is not declared secret reaches approvers in clear. Declare secrets to guarantee
  masking.
- **Approval routing that reads model-written args.** `to:` routing that reads model-written args (`$.args.*`) lets
  the model choose where the approval card goes; route from `context` instead. `viewport-hitl check` warns
  (`model_routed_approver`).
- **Edits over redacted requests replace every masked value.** With `edits: redacted`, an edit must supply a real
  value for every masked field; an edit that still holds a redaction marker is refused (`hitl.edit_touches_redacted`).
  Restoring unchanged masked values from the original args is not in 0.1.0.
- **Session grants through Claude Agent SDK `can_use_tool` need `session`.** The SDK gives `can_use_tool` no session
  id, so it stores session grants only when the host passes `session`; without it, each call is asked again. See
  [Claude Agent SDK](docs/guides/claude-agent-sdk.mdx).
- **Heuristic redaction is best effort.** Only declared secrets (`x-viewport-secret`, `writeOnly`,
  `format: password`, or policy `secrets:`) are guaranteed to be masked. See
  [Approvals](docs/concepts/approvals.mdx).
- **Some tools have no execution-time check.** Vercel AI SDK provider-executed tools ignore `toolApproval` (the adapter
  warns at setup), and Claude Agent SDK built-in tools have no wrapper, so the gate decides in the hook only. See
  [Vercel AI SDK](docs/guides/ai-sdk.mdx) and [Claude Agent SDK](docs/guides/claude-agent-sdk.mdx).
- **Paths are lexical.** Policy path conditions do not resolve symlinks (see Scope above).
