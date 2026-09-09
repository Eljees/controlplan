from __future__ import annotations

import ast
from pathlib import Path

ROUTE_METHODS = {"get", "post", "put", "patch", "delete"}
PROTECTED_PATH_PARTS = ("/admin", "/patient", "/secret", "/dashboard")
AUTH_NAMES = {
    "Depends",
    "require_auth",
    "login_required",
    "Authorization",
    "get_current_user",
    "current_user",
}
RESET_HINTS = ("expir", "timedelta", "single", "used_at", "used", "revok", "invalidate")

# Confidence vocabulary. ``epistemic`` says *what kind of fact* a finding is
# (OBSERVED = read from the syntax tree). ``confidence`` says how much the
# *interpretation* of that fact as a gap should be trusted:
#   heuristic  — name / token matching over AST nodes; review before acting
#   resolved   — the route, dependency, or call was actually resolved
CONFIDENCE_HEURISTIC = "heuristic"
CONFIDENCE_RESOLVED = "resolved"

# Calls that indicate a function is reading a collection that must be tenant-scoped.
QUERY_HINTS = {"query", "filter", "filter_by", "all", "find", "find_all", "select", "scan", "where", "items", "values", "execute", "fetchall", "fetchone", "get_many", "list"}


def _names(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            found.add(child.id)
        elif isinstance(child, ast.Attribute):
            found.add(child.attr)
        elif isinstance(child, ast.Constant) and isinstance(child.value, str):
            found.add(child.value)
    return found


def _route_path(decorator: ast.expr) -> str | None:
    if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
        return None
    if decorator.func.attr not in ROUTE_METHODS or not decorator.args:
        return None
    first = decorator.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    return None


def _has_auth(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for decorator in fn.decorator_list:
        if _names(decorator) & AUTH_NAMES:
            return True
    for arg in [*fn.args.args, *fn.args.kwonlyargs]:
        if arg.arg in AUTH_NAMES or arg.arg in {"user", "session", "principal"}:
            return True
        if arg.annotation is not None and _names(arg.annotation) & AUTH_NAMES:
            return True
    for default in [*(fn.args.defaults or []), *(fn.args.kw_defaults or [])]:
        if default is not None and _names(default) & AUTH_NAMES:
            return True
    return False


def _is_reset_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    name = fn.name.lower()
    return "reset" in name and ("password" in name or "token" in name or name.startswith("apply_"))


def _is_suspend_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return "suspend" in fn.name.lower()


def _is_delete_user_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    name = fn.name.lower()
    return "delete" in name and "user" in name


def _is_email_verify_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    name = fn.name.lower()
    return "verif" in name and "email" in name


def _arg_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    return {arg.arg for arg in [*fn.args.args, *fn.args.kwonlyargs]}


def audit_python(path: Path, source: str) -> list[dict]:
    """AST-only Python auditor. Comments and unrelated string literals are not code."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return [
            {
                "id": f"GAP-parse-{path.name}",
                "severity": "medium",
                "category": "parse-error",
                "epistemic": "OBSERVED",
                "status": "observed",
                "path": str(path),
                "expected": "file parses as Python",
                "observed": "SyntaxError",
            }
        ]
    findings: list[dict] = []
    rel = str(path)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            route = _route_path(decorator)
            if route and any(part in route for part in PROTECTED_PATH_PARTS):
                if not _has_auth(node):
                    findings.append(
                        _item(
                            f"GAP-route-{path.name}-{node.name}",
                            "critical",
                            "unguarded-endpoint",
                            rel,
                            f"{route} is behind authentication",
                            f"function {node.name} handles {route} with no auth dependency",
                        )
                    )
                    findings.append(
                        _item(
                            f"GAP-auth-{path.name}-{node.name}",
                            "critical",
                            "authentication-absent",
                            rel,
                            "protected surface has an authentication boundary",
                            f"{node.name} has no Depends/login_required/current_user",
                        )
                    )
        if _is_reset_fn(node):
            joined = " ".join(n.lower() for n in _names(node))
            if not (
                any(hint in joined for hint in RESET_HINTS if hint in {"expir", "timedelta"})
                and any(hint in joined for hint in RESET_HINTS if hint in {"single", "used", "used_at"})
                and any(hint in joined for hint in RESET_HINTS if hint in {"revok", "invalidate"})
            ):
                findings.append(
                    _item(
                        f"GAP-reset-{path.name}-{node.name}",
                        "high",
                        "password-reset-incomplete",
                        rel,
                        "reset tokens expire, are single-use, and revoke sessions",
                        f"{node.name} body has no expiry/single-use/revoke calls",
                    )
                )
        if _is_suspend_fn(node):
            body_names = {n.lower() for n in _names(node)}
            assigned = {
                t.attr.lower()
                if isinstance(t, ast.Attribute)
                else (t.id.lower() if isinstance(t, ast.Name) else "")
                for child in ast.walk(node)
                if isinstance(child, ast.Assign)
                for t in child.targets
            }
            if {"is_suspended", "suspended_at"} & assigned or "suspend" in node.name.lower():
                if "revok" not in " ".join(body_names) and "invalidate" not in " ".join(body_names):
                    findings.append(
                        _item(
                            f"GAP-suspend-{path.name}-{node.name}",
                            "high",
                            "suspension-not-enforced",
                            rel,
                            "suspension invalidates existing sessions",
                            f"{node.name} does not revoke or invalidate sessions",
                        )
                    )
        if _is_delete_user_fn(node):
            body_names = {n.lower() for n in _names(node)}
            if "revok" not in " ".join(body_names) and "cascade" not in " ".join(body_names):
                findings.append(
                    _item(
                        f"GAP-delete-{path.name}-{node.name}",
                        "high",
                        "user-deletion-incomplete",
                        rel,
                        "user deletion revokes sessions and related grants",
                        f"{node.name} has no revoke/cascade",
                    )
                )
        if _is_email_verify_fn(node):
            body_names = {n.lower() for n in _names(node)}
            if not ({"token", "code", "link"} & body_names):
                findings.append(
                    _item(
                        f"GAP-email-{path.name}-{node.name}",
                        "high",
                        "email-verification-incomplete",
                        rel,
                        "email verification uses an expiring token, code, or link",
                        f"{node.name} has no token/code/link",
                    )
                )
        args = _arg_names(node)
        tenant_args = {name for name in args if name in {"org_id", "tenant_id", "tenant"}}
        if tenant_args:
            compares = False
            for child in ast.walk(node):
                if isinstance(child, ast.Compare):
                    if _names(child) & tenant_args:
                        compares = True
            if not compares:
                # Severity is calibrated: a tenant argument that is never compared
                # is only *high* when the body reads a collection (query, filter,
                # iteration); a plain lookup like ``db.get(Org, org_id)`` stays medium.
                reads_collection = _reads_collection(node)
                findings.append(
                    _item(
                        f"GAP-tenant-{path.name}-{node.name}",
                        "high" if reads_collection else "medium",
                        "tenant-scoping-absent",
                        rel,
                        "tenant fields are applied as a query/authorization scope",
                        f"{node.name} takes {sorted(tenant_args)} but never compares them"
                        + (" while reading a collection" if reads_collection else ""),
                        basis="tenant argument present, no Compare node references it",
                    )
                )
    return findings


def _reads_collection(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for child in ast.walk(fn):
        if isinstance(child, (ast.For, ast.AsyncFor, ast.ListComp, ast.GeneratorExp, ast.SetComp, ast.DictComp)):
            return True
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
            if child.func.attr.lower() in QUERY_HINTS:
                return True
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            if child.value.strip().lower().startswith("select "):
                return True
    return False


def has_reset_test(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("test_") and "reset" in node.name.lower():
                return True
            if "reset" in node.name.lower() and any(
                isinstance(d, ast.Name) and d.id.startswith("test")
                for d in ast.walk(node)
            ):
                return True
    return False


def _item(
    finding_id: str,
    severity: str,
    category: str,
    path: str,
    expected: str,
    observed: str,
    *,
    confidence: str = CONFIDENCE_HEURISTIC,
    basis: str = "name/token match over AST nodes",
) -> dict:
    return {
        "id": finding_id,
        "severity": severity,
        "category": category,
        "epistemic": "OBSERVED",
        "confidence": confidence,
        "basis": basis,
        "status": "observed",
        "path": path,
        "expected": expected,
        "observed": observed,
        "parser": "ast",
    }
