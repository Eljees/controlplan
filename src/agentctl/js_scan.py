from __future__ import annotations

import re
from pathlib import Path

from agentctl.py_ast import PROTECTED_PATH_PARTS, RESET_HINTS

AUTH_HINTS = (
    "requireauth",
    "require_auth",
    "loginrequired",
    "authmiddleware",
    "getcurrentuser",
    "currentuser",
    "authorization",
)
ROUTE_RE = re.compile(
    r"""(?:app|router|fastify|server)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]""",
    re.I,
)
FN_RE = re.compile(
    r"""(?:async\s+)?function\s+(\w+)|(?:const|let|var|export\s+(?:async\s+)?function)\s+(\w+)""",
)


def strip_js_comments(source: str) -> str:
    """Drop // and /* */ comments; keep string contents (routes live there)."""
    out: list[str] = []
    i = 0
    n = len(source)
    quote: str | None = None
    while i < n:
        ch = source[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def audit_javascript(path: Path, source: str) -> list[dict]:
    """Comment-aware JS/TS scan. Not a TypeScript typechecker; comments are not code."""
    code = strip_js_comments(source)
    rel = str(path)
    findings: list[dict] = []
    compact = re.sub(r"\s+", " ", code)
    lower = compact.lower()
    for match in ROUTE_RE.finditer(compact):
        route = match.group(2)
        if not any(part in route for part in PROTECTED_PATH_PARTS):
            continue
        window = compact[match.end() : match.end() + 400].lower()
        if any(hint in window.replace("_", "") for hint in AUTH_HINTS):
            continue
        findings.append(
            _item(
                f"GAP-js-route-{path.name}-{match.start()}",
                "critical",
                "unguarded-endpoint",
                rel,
                f"{route} is behind authentication",
                f"JS/TS handler for {route} has no auth middleware in the following arguments",
            )
        )
        findings.append(
            _item(
                f"GAP-js-auth-{path.name}-{match.start()}",
                "critical",
                "authentication-absent",
                rel,
                "protected surface has an authentication boundary",
                f"{route} has no requireAuth/loginRequired/getCurrentUser",
            )
        )
    for match in FN_RE.finditer(compact):
        name = match.group(1) or match.group(2) or ""
        lname = name.lower()
        if "reset" in lname and ("password" in lname or "token" in lname or lname.startswith("apply")):
            window = compact[match.start() : match.start() + 800].lower()
            if not (
                any(h in window for h in RESET_HINTS if h in {"expir", "timedelta"})
                and any(h in window for h in RESET_HINTS if h in {"single", "used", "used_at"})
                and any(h in window for h in RESET_HINTS if h in {"revok", "invalidate"})
            ):
                findings.append(
                    _item(
                        f"GAP-js-reset-{path.name}-{name}",
                        "high",
                        "password-reset-incomplete",
                        rel,
                        "reset tokens expire, are single-use, and revoke sessions",
                        f"{name} body has no expiry/single-use/revoke calls",
                    )
                )
    del lower
    return findings


def _item(
    finding_id: str,
    severity: str,
    category: str,
    path: str,
    expected: str,
    observed: str,
) -> dict:
    return {
        "id": finding_id,
        "severity": severity,
        "category": category,
        "epistemic": "OBSERVED",
        "confidence": "heuristic",
        "basis": "regex over comment-stripped source; not a parser",
        "status": "observed",
        "path": path,
        "expected": expected,
        "observed": observed,
        "parser": "js-scan",
    }
