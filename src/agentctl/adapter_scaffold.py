"""Community adapter scaffold. Does not register kernel authority."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

RESERVED = {
    "authorize",
    "kernel",
    "control_kernel",
    "agentd",
    "agentctl",
    "sandbox",
    "claude_code",
    "claude",
    "cursor",
    "mcp",
    "copilot",
    "cline",
    "roo",
}

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")

HOOK = '''from __future__ import annotations

import json
import os
import sys

from agentd.client import DEFAULT_URL, intercept_remote


def main() -> int:
    """Fail closed if agentd is down. This hook does not execute the tool."""
    hook = json.load(sys.stdin)
    hook["adapter"] = {name!r}
    hook.setdefault("actor", os.environ.get("AGENTD_ACTOR", "agent:coder"))
    hook.setdefault("cwd", os.getcwd())
    url = os.environ.get("AGENTD_URL", DEFAULT_URL)
    result = intercept_remote(url, hook)
    sys.stdout.write(json.dumps(result) + "\\n")
    if result.get("permissionDecision") == "allow" or result.get("outcome") == "allow":
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
'''

ADAPTER_README = """# {title} adapter

Community scaffold. Install success is not intercept proof.

## Coverage (fill in)

- Pre-tool intercept: unknown
- Fail-closed when agentd is down: required
- Host-side GUI writes: not S1-sandboxed

## Next

1. Map this host's hook or MCP payload onto `intercept_remote`.
2. Document CONTROLLED vs host-side tools in `community/adapters/{name}.md`.
3. Run `agentctl conformance --adapter {name}`.
4. Open a PR only after a Discussion / `needs design` issue agrees.
"""

CONFORMANCE_README = """# {title} conformance

Disposable notes for `agentctl conformance --adapter {name}`.

Until evaluate logic is registered, conformance lists this adapter as UNSUPPORTED.
That is correct. Do not treat a scaffold as beta-supported.
"""

COMMUNITY_DOC = """# {title}

Community adapter. Discuss first before a large PR.

S1 isolates CLI agents and commands launched inside its workspace. It does not sandbox arbitrary GUI editor processes operating on the host checkout.

## Status

scaffold

## Owner

<!-- become the person for this adapter -->
"""


class ScaffoldError(ValueError):
    pass


def validate_name(name: str) -> str:
    slug = name.strip().lower()
    if not NAME_RE.fullmatch(slug):
        raise ScaffoldError("adapter name must be lowercase letters, digits, and hyphens")
    if slug in RESERVED:
        raise ScaffoldError(f"{slug} is reserved; extend the existing adapter instead")
    return slug


def scaffold(root: Path, name: str) -> dict[str, Any]:
    slug = validate_name(name)
    title = slug.replace("-", " ").title()
    paths = {
        root / "adapters" / slug / "hook.py": HOOK.format(name=slug),
        root / "adapters" / slug / "README.md": ADAPTER_README.format(name=slug, title=title),
        root / "tests" / "adapter-conformance" / slug / "README.md": CONFORMANCE_README.format(
            name=slug, title=title
        ),
        root / "community" / "adapters" / slug / "README.md": COMMUNITY_DOC.format(
            name=slug, title=title
        ),
    }
    created = 0
    unchanged = 0
    written: list[str] = []
    for path, text in paths.items():
        rel = str(path.relative_to(root))
        written.append(rel)
        if path.exists() and path.read_text(encoding="utf-8") == text:
            unchanged += 1
            continue
        if path.exists():
            unchanged += 1
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        created += 1
    action = "created" if created else "unchanged"
    return {
        "action": action,
        "adapter": slug,
        "created": created,
        "unchanged": unchanged,
        "paths": written,
        "next": f"agentctl conformance --adapter {slug}",
    }
