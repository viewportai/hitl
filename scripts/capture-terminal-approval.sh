#!/usr/bin/env bash
# Regenerates docs/assets/terminal-approval.gif with vhs (https://github.com/charmbracelet/vhs) from a real run of
# examples/python/quickstart. Run from the repo root after `make setup`. The recording uses a neutral identity: a
# scratch HOME, USER=demo and a bare `$ ` prompt, so no real names, home paths or machine names appear.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v vhs >/dev/null || { echo "vhs is required: brew install vhs" >&2; exit 1; }
uv_cache="$(uv cache dir)"                       # keep the real uv cache, outside the demo HOME
demo_home="$(mktemp -d "${TMPDIR:-/tmp}/hitl-demo-home.XXXXXX")"
trap 'rm -rf "$demo_home"' EXIT INT TERM
env -i PATH="$PATH" TERM=xterm-256color HOME="$demo_home" USER=demo LOGNAME=demo UV_CACHE_DIR="$uv_cache" \
  vhs docs/assets/terminal-approval.tape
ls -l docs/assets/terminal-approval.gif
