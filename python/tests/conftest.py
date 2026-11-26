from __future__ import annotations

import os

pytest_plugins = ["viewportai.hitl.pytest_plugin"]

pytest_plugins += ["pytester"]

# Gates on shared stores need a redaction key (F2); tests that check the error unset it.
os.environ.setdefault("VIEWPORT_HITL_REDACT_KEY", "test-redaction-master-key-0001-for-the-suite")
