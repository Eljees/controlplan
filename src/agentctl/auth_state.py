"""WRITE / READ / ENFORCE / CLEAR for auth state. Static, never HIGH.

Unresolved stays UNKNOWN. Storage without enforcement is E2 medium, not FAIL-as-HIGH.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from agentctl.findings import attach
from agentctl.py_ast import AUTH_NAMES, _names

_SKIP_DIRS = {
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".git",
    "site-packages",
    "dist",
    "build",
    ".agentcontrol",
}

STATES: dict[str, dict[str, Any]] = {
    "suspension": {
        "write": {"suspended", "suspended_at", "is_suspended"},
        "enforce_fn": {"login", "session_valid", "authenticate", "middleware"},
        "clear_fn": {"reactivate", "unsuspend", "restore"},
        "write_fn": {"suspend"},
    },
    "email_verified": {
        "write": {"verified", "email_verified", "is_verified", "verified_at"},
        "enforce_fn": {"login", "authenticate", "middleware", "require_verified"},
        "clear_fn": set(),
        "write_fn": {"verify_email", "verify"},
    },
    "session_revoke": {
        "write": {"sessions", "session"},
        "enforce_fn": {"logout", "revoke", "invalidate", "apply_reset", "reset"},
        "clear_fn": set(),
        "write_fn": {"logout", "revoke", "invalidate"},
    },
    "reset_token": {
        "write": {"used", "used_at", "expires", "expiry", "ttl", "tokens"},
        "enforce_fn": {"apply_reset", "reset", "consume"},
        "clear_fn": set(),
        "write_fn": {"request_reset", "apply_reset"},
    },
}

_ENFORCE_HINTS = (
    "login",
    "session_valid",
    "middleware",
    "guard",
    "authenticate",
    "revoke",
    "logout",
    "invalidate",
)
_REVOKE_CALLS = {"revoke", "revoke_all", "invalidate", "logout", "expire_sessions"}
_ALTERNATE_ENFORCEMENT = AUTH_NAMES | {
    "AccountStateGuard",
    "suspended_at",
    "is_active",
    "user.active",
    "LoginRequiredMiddleware",
}


def extract_auth_states(root: str | Path) -> dict[str, Any]:
    root_path = Path(root)
    states = {
        name: {"write": [], "read": [], "enforce": [], "clear": []}
        for name in STATES
    }
    for path in sorted(root_path.rglob("*.py")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            names = {n.lower() for n in _names(node)}
            fn = node.name.lower()
            loc = {"file": str(path), "line": node.lineno, "function": node.name}
            for state, spec in STATES.items():
                write_attrs = {a.lower() for a in spec["write"]}
                assigned = _assigns_attr(node, write_attrs)
                if assigned:
                    states[state]["write"].append(loc)
                elif names & write_attrs:
                    states[state]["read"].append(loc)
                if names & write_attrs and _looks_like_enforce(node, spec["enforce_fn"]):
                    states[state]["enforce"].append(loc)
                if spec["clear_fn"] and any(c in fn for c in spec["clear_fn"]):
                    states[state]["clear"].append(loc)
    return {"states": states, "source": "ast"}


def auth_state_findings(root: str | Path) -> list[dict[str, Any]]:
    """Precision-first: emit gaps, not PASS spam. Missing WRITE is UNKNOWN, never FAIL."""
    extracted = extract_auth_states(root)
    writers = _named_writers(root)
    findings: list[dict[str, Any]] = []
    for name, buckets in extracted["states"].items():
        writes = buckets["write"]
        enforces = buckets["enforce"]
        if writes and not enforces:
            findings.append(
                attach(
                    {
                        "id": f"finding:auth.{name}.storage-without-enforce",
                        "category": f"auth-state-{name}",
                        "path": writes[0]["file"],
                        "expected": f"{name} state is enforced, not only stored",
                        "observed": f"WRITE at {_join_locs(writes)}; no ENFORCE path resolved",
                        "result": "FAIL",
                    },
                    ok=False,
                    grade="E2",
                )
            )
            continue
        if writers.get(name) and not writes:
            findings.append(
                attach(
                    {
                        "id": f"finding:auth.{name}.missing-write",
                        "category": f"auth-state-{name}",
                        "path": str(root),
                        "expected": f"{name} state is stored",
                        "observed": f"function {writers[name]} exists; no state attribute write resolved",
                        "result": "UNKNOWN",
                    },
                    ok=None,
                    grade="E1",
                    missing=True,
                )
            )
    return findings


def _named_writers(root: str | Path) -> dict[str, str]:
    found: dict[str, str] = {}
    root_path = Path(root)
    for path in sorted(root_path.rglob("*.py")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            fn = node.name.lower()
            for state, spec in STATES.items():
                if state in found:
                    continue
                if any(w in fn for w in spec["write_fn"]):
                    found[state] = node.name
    return found


def falsify(root: str | Path, finding: dict[str, Any]) -> dict[str, Any]:
    """Search alternate enforcement before treating a FAIL as confirmed.

    Executable E3 FAILs stay FAIL. Static counter-evidence is recorded, not a pass.
    Unresolved alternate paths do not become FAIL.
    """
    needles = _needles_for(finding)
    hits = [
        h
        for h in _search_names(root, needles)
        if any(hint in h["function"].lower() for hint in _ENFORCE_HINTS)
    ]
    if not hits:
        return {
            "challenged": True,
            "challenge": "no alternate enforcement found",
            "challenge_result": "confirmed",
        }
    sample = ", ".join(f"{h['function']} ({h['file']}:{h['line']})" for h in hits[:3])
    grade = finding.get("evidence_grade")
    if grade in ("E3", "E4"):
        return {
            "challenged": True,
            "challenge": f"static also saw {sample}; executable observation still stands",
            "challenge_result": "confirmed",
        }
    finding["severity"] = "medium"
    finding["result"] = "UNKNOWN"
    finding["classification"] = "unverified"
    finding["statement"] = f"Could not verify: {finding.get('expected')}"
    return {
        "challenged": True,
        "challenge": f"alternate enforcement may exist: {sample}",
        "challenge_result": "unresolved",
    }


def _assigns_attr(fn: ast.FunctionDef | ast.AsyncFunctionDef, attrs: set[str]) -> bool:
    for child in ast.walk(fn):
        if isinstance(child, ast.Assign):
            for target in child.targets:
                if _assign_name(target).lower() in attrs:
                    return True
        if isinstance(child, ast.AugAssign) and _assign_name(child.target).lower() in attrs:
            return True
        if isinstance(child, ast.Subscript) and isinstance(child.ctx, ast.Store):
            if _assign_name(child).lower() in attrs:
                return True
    return False


def _assign_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Subscript):
        slice_name = _assign_name(node.slice)
        if slice_name:
            return slice_name
        return _assign_name(node.value)
    return ""


def _looks_like_enforce(fn: ast.FunctionDef | ast.AsyncFunctionDef, enforce_fn: set[str]) -> bool:
    name = fn.name.lower()
    if not any(hint in name for hint in enforce_fn):
        return False
    for child in ast.walk(fn):
        if isinstance(child, ast.Raise):
            return True
        if isinstance(child, ast.Return) and child.value is not None:
            return True
        if isinstance(child, ast.Compare):
            return True
    return False


def _join_locs(rows: list[dict[str, Any]]) -> str:
    return "; ".join(f"{row['function']} ({row['file']}:{row['line']})" for row in rows[:4])


def _needles_for(finding: dict[str, Any]) -> set[str]:
    text = " ".join(
        str(finding.get(key) or "")
        for key in ("expected", "observed", "workflow", "category", "id")
    ).lower()
    needles = set(_ALTERNATE_ENFORCEMENT)
    if "session" in text or "revoke" in text:
        needles |= _REVOKE_CALLS
    if "suspend" in text:
        needles |= {"suspended", "suspended_at", "is_suspended", "is_active"}
    if "verif" in text:
        needles |= {"verified", "email_verified"}
    return {n.lower() for n in needles}


def _search_names(root: str | Path, needles: set[str]) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    root_path = Path(root)
    if not needles:
        return hits
    for path in sorted(root_path.rglob("*.py")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            names = {n.lower() for n in _names(node)}
            if names & needles:
                hits.append({"file": str(path), "line": node.lineno, "function": node.name})
    return hits
