from __future__ import annotations

import json
import os
import sys

# Stdlib-only import path: agentd.client must never pull the kernel in.
from agentd.client import DEFAULT_URL, intercept_remote


def main() -> int:
    """Claude Code PreToolUse stdin hook. Fail closed if agentd is down."""
    hook = json.load(sys.stdin)
    hook["adapter"] = "claude_code"
    hook.setdefault("actor", os.environ.get("AGENTD_ACTOR", "agent:claude-code"))
    hook.setdefault("cwd", os.getcwd())
    url = os.environ.get("AGENTD_URL", DEFAULT_URL)
    result = intercept_remote(url, hook)
    sys.stdout.write(json.dumps(result) + "\n")
    if result.get("permissionDecision") == "allow" or result.get("outcome") == "allow":
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
