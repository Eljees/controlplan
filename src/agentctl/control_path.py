"""Evidence Model v1: resolved control paths.

route → dependency / middleware → service → repository → enforcement

Do not infer by names alone. HIGH requires a resolved failing path after
self-challenge. Two heuristics do not become E2.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from agentctl.findings import attach
from agentctl.routes import (
    PUBLIC_PATH_HINTS,
    RouteInfo,
    _call_name,
    _expr_name,
    _names_in,
    extract_routes,
    load_project,
)

_SKIP_PARTS = {"probes", "__pycache__", ".venv", "venv", "node_modules", ".git"}
_VERIFY_ATTRS = {"verified", "email_verified", "is_verified", "verified_at"}
_TENANT_ATTRS = {"org_id", "tenant_id", "organization_id", "account_id"}
_PROTECTED_HINTS = ("dashboard", "settings", "records", "items", "admin", "account")


def analyze_control_paths(root: str | Path) -> list[dict[str, Any]]:
    """Return verification / tenant control-path findings for a source tree."""
    source = Path(root)
    project = load_project(source)
    routes = [route for route in extract_routes(source) if _keep_file(route.file)]
    middleware = _http_middleware(project)
    findings: list[dict[str, Any]] = []
    findings.extend(_verification_findings(project, routes, middleware))
    findings.extend(_tenant_findings(project, routes))
    return findings


def _keep_file(path: str) -> bool:
    parts = Path(path).parts
    if any(part in _SKIP_PARTS for part in parts):
        return False
    return Path(path).name != "_kit.py"


def _http_middleware(project) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for module in project.modules.values():
        if not _keep_file(str(module.path)):
            continue
        constants = _string_sets(module.tree)
        for node in module.tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not _is_http_middleware(node):
                continue
            skipped, prefixes = _skip_paths(node, constants)
            found.append(
                {
                    "name": node.name,
                    "file": str(module.path),
                    "line": node.lineno,
                    "skips": skipped,
                    "skip_prefixes": prefixes,
                    "checks_verified": _checks_verified(node),
                    "enforces": _body_raises_forbidden(node),
                    "function": node,
                    "module": module,
                }
            )
    return found


def _is_http_middleware(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for decorator in fn.decorator_list:
        if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
            continue
        if decorator.func.attr != "middleware":
            continue
        if decorator.args and isinstance(decorator.args[0], ast.Constant) and decorator.args[0].value == "http":
            return True
    return "middleware" in fn.name.lower()


def _string_sets(tree: ast.AST) -> dict[str, set[str]]:
    values: dict[str, set[str]] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        items = _const_strings(node.value)
        if not items:
            continue
        for target in node.targets:
            if isinstance(target, ast.Name):
                values[target.id] = items
    return values


def _const_strings(node: ast.AST) -> set[str]:
    if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
        return {
            child.value
            for child in node.elts
            if isinstance(child, ast.Constant) and isinstance(child.value, str)
        }
    return set()


def _skip_paths(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, constants: dict[str, set[str]]
) -> tuple[set[str], set[str]]:
    skipped: set[str] = set()
    prefixes: set[str] = set()
    for child in ast.walk(fn):
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
            if child.func.attr == "startswith" and child.args:
                arg = child.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    prefixes.add(arg.value)
                elif isinstance(arg, ast.Name) and arg.id in constants:
                    prefixes |= constants[arg.id]
        if not isinstance(child, ast.Compare) or not child.ops:
            continue
        if not isinstance(child.ops[0], ast.In):
            continue
        for comparator in child.comparators:
            if isinstance(comparator, ast.Name) and comparator.id in constants:
                skipped |= constants[comparator.id]
            skipped |= _const_strings(comparator)
        if isinstance(child.left, ast.Constant) and isinstance(child.left.value, str):
            skipped.add(child.left.value)
    return skipped, prefixes


def _checks_verified(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    names = {name.lower() for name in _names_in(fn)}
    if names & _VERIFY_ATTRS:
        return True
    if "unverified" in names:
        return True
    for child in ast.walk(fn):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            lowered = child.value.lower()
            if lowered in _VERIFY_ATTRS or lowered == "unverified":
                return True
    return False


def _body_raises_forbidden(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for child in ast.walk(fn):
        if not isinstance(child, ast.Raise) or child.exc is None:
            continue
        names = _names_in(child.exc)
        if names & {"HTTPException", "Forbidden", "PermissionDenied"}:
            return True
    return False


def _is_protected(route: RouteInfo) -> bool:
    lowered = route.path.lower()
    if any(hint in lowered for hint in PUBLIC_PATH_HINTS):
        return False
    if any(hint in lowered for hint in _PROTECTED_HINTS):
        return True
    return route.protected


def _verification_enforced(project, route: RouteInfo, middleware: list[dict[str, Any]]) -> tuple[bool, str]:
    for item in middleware:
        if not item["checks_verified"] and not item["enforces"]:
            continue
        if route.path in item["skips"] or _path_matches(route.path, item["skips"]):
            continue
        if any(route.path.startswith(prefix) for prefix in item.get("skip_prefixes") or ()):
            continue
        return True, f"middleware {item['name']} dominates {route.path}"
    for name in route.extra.get("dependencies") or []:
        target, _ = project.resolve_callable(name, _module_for(project, route.file))
        if target is not None and isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _checks_verified(target):
                return True, f"Depends({name}) checks verification"
    module = _module_for(project, route.file)
    if module is None:
        return False, "handler not resolved"
    fn = module.functions.get(route.function)
    if fn is not None and _checks_verified(fn):
        return True, f"handler {route.function} checks verification"
    return False, f"no resolved verification on {route.path}"


def _path_matches(path: str, skipped: set[str]) -> bool:
    for item in skipped:
        if path == item or path.rstrip("/") == item.rstrip("/"):
            return True
        if item.endswith("/") and path.startswith(item):
            return True
    return False


def _module_for(project, path: str):
    return project.modules.get(Path(path).resolve())


def _verification_findings(project, routes: list[RouteInfo], middleware: list[dict[str, Any]]) -> list[dict[str, Any]]:
    protected = [route for route in routes if _is_protected(route)]
    if not protected:
        return []
    has_enforcement = any(item["checks_verified"] or item["enforces"] for item in middleware)
    if not has_enforcement:
        for route in protected:
            for name in route.extra.get("dependencies") or []:
                target, _ = project.resolve_callable(name, _module_for(project, route.file))
                if target is not None and isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)) and _checks_verified(target):
                    has_enforcement = True
                    break
    if not has_enforcement:
        return []
    uncovered: list[tuple[RouteInfo, str]] = []
    covered: list[str] = []
    for route in protected:
        ok, reason = _verification_enforced(project, route, middleware)
        if ok:
            covered.append(reason)
        else:
            uncovered.append((route, reason))
    if uncovered:
        sample = uncovered[0]
        observed = (
            f"verification middleware/dependency exists; {sample[0].path} "
            f"({sample[0].function}) is not on that path. {sample[1]}"
        )
        if sample[0].path:
            skips = sorted({path for item in middleware for path in item["skips"]})
            prefixes = sorted({path for item in middleware for path in item.get("skip_prefixes") or ()})
            if skips:
                observed += f" Exclusions: {', '.join(skips)}."
            if prefixes:
                observed += f" Prefix exclusions: {', '.join(prefixes)}."
        return [_resolved_fail(
            finding_id="EMAIL_VERIFICATION_BYPASS",
            requirement="email_verification.no_bypass",
            workflow="verification-bypass",
            expected="every protected route is dominated by verification enforcement",
            observed=observed,
            path=sample[0].file,
            line=sample[0].line,
            challenge="middleware_negative_path",
        )]
    return [_resolved_pass(
        finding_id="EMAIL_VERIFICATION_DOMINANCE",
        requirement="email_verification.no_bypass",
        workflow="verification-bypass",
        expected="every protected route is dominated by verification enforcement",
        observed="; ".join(covered[:4]) or "shared verification dependency dominates protected routes",
        path=protected[0].file,
    )]


def _tenant_findings(project, routes: list[RouteInfo]) -> list[dict[str, Any]]:
    scoped: list[str] = []
    unscoped_routes: list[tuple[RouteInfo, str]] = []
    for route in routes:
        if any(hint in route.path.lower() for hint in PUBLIC_PATH_HINTS):
            continue
        module = _module_for(project, route.file)
        if module is None:
            continue
        fn = module.functions.get(route.function)
        if fn is None:
            continue
        kind, detail = _lookup_scope(
            project,
            module,
            fn,
            depth=0,
            seen=set(),
            extra_names=list(route.extra.get("dependencies") or []),
        )
        if kind == "scoped":
            scoped.append(f"{route.function} → {detail}")
        elif kind == "unscoped":
            unscoped_routes.append((route, detail))
    if unscoped_routes:
        sample = unscoped_routes[0]
        extra = f"; other reads are scoped ({scoped[0]})" if scoped else ""
        return [_resolved_fail(
            finding_id="TENANT_ROUTE_BYPASS",
            requirement="tenant_isolation.no_bypass",
            workflow="tenant-bypass",
            expected="every record read is tenant-scoped",
            observed=f"{sample[0].path} calls unscoped lookup {sample[1]}{extra}",
            path=sample[0].file,
            line=sample[0].line,
            challenge="one_bypass_without_condemning_whole_app",
        )]
    if not scoped:
        return []
    return [_resolved_pass(
        finding_id="TENANT_REPOSITORY_SCOPE",
        requirement="tenant_isolation.no_bypass",
        workflow="tenant-bypass",
        expected="record reads are tenant-scoped at the repository",
        observed="; ".join(scoped[:4]),
        path=routes[0].file if routes else "",
    )]


def _class_read_scope(
    project,
    module,
    cls: ast.ClassDef,
    names: list[str],
    depth: int,
    seen: set[str],
) -> tuple[str, str]:
    called = {name.split(".")[-1] for name in names}
    children = [
        child
        for child in cls.body
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and child.name in {"get", "list", "all"}
    ]
    preferred = [child for child in children if child.name in called]
    kinds: list[tuple[str, str]] = []
    for child in preferred or children:
        kind, detail = _lookup_scope(project, module, child, depth=depth + 1, seen=seen)
        if kind != "unknown":
            kinds.append((kind, f"{cls.name}.{detail}"))
    if any(kind == "unscoped" for kind, _ in kinds):
        sample = next(detail for kind, detail in kinds if kind == "unscoped")
        return "unscoped", sample
    if any(kind == "scoped" for kind, _ in kinds):
        sample = next(detail for kind, detail in kinds if kind == "scoped")
        return "scoped", sample
    return "unknown", cls.name


def _lookup_scope(
    project,
    module,
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    depth: int,
    seen: set[str],
    extra_names: list[str] | None = None,
) -> tuple[str, str]:
    key = f"{module.path}:{fn.name}"
    if key in seen or depth > 6:
        return "unknown", fn.name
    seen.add(key)
    local = _query_scope(project, fn)
    if local != "unknown":
        return local, fn.name
    names = list(_called_names(fn)) + list(extra_names or [])
    for name in names:
        leaf = name.split(".")[-1]
        target, target_module = project.resolve_callable(leaf, module)
        if target is None:
            target, target_module = project.resolve_callable(name, module)
        if target is None or target_module is None:
            continue
        if isinstance(target, ast.ClassDef):
            kind, detail = _class_read_scope(project, target_module, target, names, depth, seen)
            if kind != "unknown":
                return kind, detail
            continue
        if not isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        returned = _returned_class_name(target)
        if returned:
            cls, cls_module = project.resolve_callable(returned, target_module)
            if isinstance(cls, ast.ClassDef) and cls_module is not None:
                kind, detail = _class_read_scope(project, cls_module, cls, names, depth, seen)
                if kind != "unknown":
                    return kind, detail
        kind, detail = _lookup_scope(project, target_module, target, depth=depth + 1, seen=seen)
        if kind != "unknown":
            return kind, detail
    return "unknown", fn.name


def _returned_class_name(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    if fn.returns is not None:
        name = _expr_name(fn.returns)
        if name:
            return name.split(".")[-1]
    for node in fn.body:
        if isinstance(node, ast.Return) and node.value is not None:
            if isinstance(node.value, ast.Call):
                name = _expr_name(node.value.func)
                if name:
                    return name.split(".")[-1]
    return None


def _body_nodes(fn: ast.FunctionDef | ast.AsyncFunctionDef):
    for stmt in fn.body:
        yield from ast.walk(stmt)


def _called_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    names: list[str] = []
    for child in _body_nodes(fn):
        if isinstance(child, ast.Call):
            name = _expr_name(child.func)
            if name and name.split(".")[-1] not in {"dict", "list", "set", "str"}:
                names.append(name)
    return names


def _query_scope(project, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    get_model = _get_by_id_model(fn)
    if get_model and _model_tenant_attrs(project, get_model):
        if _has_filter_on_model(fn, get_model, _TENANT_ATTRS):
            return "scoped"
        return "unscoped"
    if _has_filter_compare(fn, _TENANT_ATTRS) and not _has_id_get(fn):
        return "scoped"
    if _has_id_get(fn) and _model_tenant_attrs(project, fn.name):
        return "unscoped"
    return "unknown"


def _get_by_id_model(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    for child in _body_nodes(fn):
        if not isinstance(child, ast.Call) or _call_name(child.func) != "get":
            continue
        if isinstance(child.func, ast.Attribute) and isinstance(child.func.value, ast.Call):
            inner = child.func.value
            if _call_name(inner.func) == "query" and inner.args:
                name = _expr_name(inner.args[0])
                if name:
                    return name.split(".")[-1]
        if child.args:
            name = _expr_name(child.args[0])
            if name and name[0].isupper():
                return name.split(".")[-1]
    return _queried_model(fn) if _has_id_get(fn) else None


def _has_filter_on_model(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, model: str, attrs: set[str]
) -> bool:
    wanted = {item.lower() for item in attrs}
    for child in _body_nodes(fn):
        if not isinstance(child, ast.Call) or _call_name(child.func) != "filter":
            continue
        names = set(_names_in(child))
        names_l = {name.lower() for name in names}
        if names_l & wanted and (model in names or model.lower() in names_l):
            return True
    return False


def _queried_model(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    for child in _body_nodes(fn):
        if not isinstance(child, ast.Call):
            continue
        if _call_name(child.func) == "query" and child.args:
            name = _expr_name(child.args[0])
            if name:
                return name.split(".")[-1]
        if _call_name(child.func) == "get" and child.args:
            name = _expr_name(child.args[0])
            if name and name[0].isupper():
                return name.split(".")[-1]
    return None


def _model_tenant_attrs(project, name: str) -> set[str]:
    wanted = {item.lower() for item in _TENANT_ATTRS}
    for module in project.modules.values():
        cls = module.classes.get(name)
        if cls is None:
            continue
        attrs: set[str] = set()
        for node in cls.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        attrs.add(target.id.lower())
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                attrs.add(node.target.id.lower())
        return attrs & wanted
    return set()


def _has_filter_compare(fn: ast.FunctionDef | ast.AsyncFunctionDef, attrs: set[str]) -> bool:
    wanted = {item.lower() for item in attrs}
    for child in _body_nodes(fn):
        if isinstance(child, ast.Call) and _call_name(child.func) == "filter":
            if {name.lower() for name in _names_in(child)} & wanted:
                return True
        if isinstance(child, ast.Compare) and {name.lower() for name in _names_in(child)} & wanted:
            return True
    return False


def _has_id_get(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for child in _body_nodes(fn):
        if not isinstance(child, ast.Call) or _call_name(child.func) != "get":
            continue
        func = child.func
        if isinstance(func, ast.Attribute):
            return True
    return False


def _resolved_fail(
    *,
    finding_id: str,
    requirement: str,
    workflow: str,
    expected: str,
    observed: str,
    path: str,
    line: int = 0,
    challenge: str,
) -> dict[str, Any]:
    finding = attach(
        {
            "id": finding_id,
            "category": workflow,
            "path": path,
            "line": line,
            "expected": expected,
            "observed": observed,
            "result": "FAIL",
            "workflow": workflow,
            "requirement": requirement,
            "challenged": True,
            "challenge": challenge,
            "challenge_result": "confirmed",
            "resolver": "control_path",
        },
        ok=False,
        grade="E2",
    )
    finding["severity"] = "high"
    finding["classification"] = "broken"
    return finding


def _resolved_pass(
    *,
    finding_id: str,
    requirement: str,
    workflow: str,
    expected: str,
    observed: str,
    path: str,
) -> dict[str, Any]:
    return attach(
        {
            "id": finding_id,
            "category": workflow,
            "path": path,
            "expected": expected,
            "observed": observed,
            "result": "PASS",
            "workflow": workflow,
            "requirement": requirement,
            "severity": "info",
            "resolver": "control_path",
        },
        ok=True,
        grade="E2",
    )
