# README assets

Captured from the real software; regenerate them instead of editing them.

- `terminal-approval.gif`: the terminal approval prompt in a real run of `examples/python/quickstart` (one approve,
  one deny with a reason), recorded with vhs from `terminal-approval.tape` by `scripts/capture-terminal-approval.sh`
  (run from the repo root after `make setup`; it uses a scratch HOME, `USER=demo` and a bare `$ ` prompt).
- `console-approval-card-light.png`, `console-approval-card-dark.png`: an `issue_refund` approval in Viewport Console,
  captured from real software by the console repo's `packages/web/scripts/capture-visuals.mjs` at console commit
  71febdd (`make build && node packages/web/scripts/capture-visuals.mjs --daemon ../daemon --out docs/assets`, run in
  the console repo).
