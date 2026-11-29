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
