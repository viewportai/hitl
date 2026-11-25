# Security policy

Please report vulnerabilities privately through GitHub security advisories on `viewportai/hitl`, not in public
issues. We aim to acknowledge reports within three working days.

This package exists to stop agent side effects that nobody approved, so anything that lets an action run without a
valid approval is a vulnerability.

In scope:

- Approval bypass: an action executes without an approval, or after a denial, expiry or revocation.
- Replay of approvals: an approval or link token used more than once, or on a different action, tenant or call.
- Digest mismatch between the arguments that were approved and the arguments that were executed.
- Races in decide and consume: double consume, lost updates, or a decision that survives a competing transition.
- Self-approval, non-member approval or quorum miscounting.
- Webhook or Slack signature spoofing: signature checks that are not over the raw body, are not constant-time,
  skip the timestamp window, or accept replays.
- Signed link forgery or tampering.
- Anything that fails open: errors, timeouts, unknown results, store failures or missing approvers that allow
  instead of deny.
- Tampering with receipts that `verify` does not detect.
- Secrets leaking into receipts, logs or channel messages.
