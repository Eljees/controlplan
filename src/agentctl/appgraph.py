from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from agentctl.appfacts import collect_facts
from agentctl.py_ast import (
    AUTH_NAMES,
    PROTECTED_PATH_PARTS,
    _has_auth,
    _is_reset_fn,
    _is_suspend_fn,
    _names,
    _route_path,
    audit_python,
)
from agentctl.reconcile import load_application_contract


def extract_application_graph(root: str | Path) -> dict[str, Any]:
    """AST Application Graph: routes, workflows, observed constraints."""
    root_path = Path(root)
    routes: list[dict[str, Any]] = []
    workflows: set[str] = set()
    constraints = {
        "tenant_isolation": "absent",
        "session_revoke_on_reset": "absent",
        "protected_routes_authenticated": "absent",
    }
    surfaces: list[str] = []
    for path in sorted(root_path.rglob("*.py")):
        surfaces.append(str(path))
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        findings = audit_python(path, source)
        categories = {item["category"] for item in findings}
        if "tenant-scoping-absent" not in categories:
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = {a.arg for a in [*node.args.args, *node.args.kwonlyargs]}
                    if {"org_id", "tenant_id", "tenant"} & args:
                        for child in ast.walk(node):
                            if isinstance(child, ast.Compare) and _names(child) & args:
                                constraints["tenant_isolation"] = "present"
        if "password-reset-incomplete" not in categories:
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_reset_fn(node):
                    joined = " ".join(_names(node)).lower()
                    if "revok" in joined or "invalidate" in joined:
                        constraints["session_revoke_on_reset"] = "present"
                        workflows.add("password-reset")
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if _is_reset_fn(node):
                workflows.add("password-reset")
            if _is_suspend_fn(node) or "login" in node.name.lower() or "signup" in node.name.lower():
                workflows.add("session-lifecycle")
            for decorator in node.decorator_list:
                route = _route_path(decorator)
                if not route:
                    continue
                authed = _has_auth(node) or bool(_names(decorator) & AUTH_NAMES)
                routes.append(
                    {
                        "path": route,
                        "function": node.name,
                        "file": str(path),
                        "authenticated": authed,
                    }
                )
                if any(part in route for part in PROTECTED_PATH_PARTS) and authed:
                    constraints["protected_routes_authenticated"] = "present"
    if any(not item["authenticated"] and any(p in item["path"] for p in PROTECTED_PATH_PARTS) for item in routes):
        if constraints["protected_routes_authenticated"] != "present":
            constraints["protected_routes_authenticated"] = "absent"
    facts = collect_facts(root_path, routes=routes)
    return {
        "surfaces": surfaces,
        "routes": routes,
        "workflows": sorted(workflows),
        "constraints": constraints,
        "source": "ast",
        "facts": facts,
    }


APP_NS = "https://agentcontrol.io/app#"


def emit_application_ttl(graph: dict[str, Any]) -> str:
    """Stored Application Graph as Turtle. Not the kernel nine-kind TBox."""
    lines = [
        f"@prefix app: <{APP_NS}> .",
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .",
        "",
        "app:graph a app:ApplicationGraph .",
    ]
    for index, route in enumerate(graph.get("routes") or []):
        iri = f"app:route_{index}"
        path = str(route.get("path") or "").replace("\\", "\\\\").replace('"', '\\"')
        file_name = str(route.get("file") or "").replace("\\", "\\\\").replace('"', '\\"')
        authed = "true" if route.get("authenticated") else "false"
        lines.append(
            f'{iri} a app:Route ; app:path "{path}" ; app:file "{file_name}" ; '
            f"app:authenticated {authed} ."
        )
    for workflow in graph.get("workflows") or []:
        safe = str(workflow).replace("-", "_")
        lines.append(f"app:workflow_{safe} a app:Workflow ; app:name \"{workflow}\" .")
    for name, value in (graph.get("constraints") or {}).items():
        lines.append(
            f'app:constraint_{name} a app:Constraint ; app:name "{name}" ; '
            f'app:observed "{value}" .'
        )
    facts = graph.get("facts") or {}
    for kind, items in facts.items():
        for index, item in enumerate(items):
            name = str(item.get("name") or "").replace("\\", "\\\\").replace('"', '\\"')
            if not name:
                continue
            lines.append(
                f'app:fact_{kind}_{index} a app:Fact ; app:kind "{kind}" ; app:name "{name}" .'
            )
    return "\n".join(lines) + "\n"


def reconcile_application_contract(contract_path: str | Path, app_root: str | Path) -> dict[str, Any]:
    declared = load_application_contract(contract_path)
    graph = extract_application_graph(app_root)
    declared_workflows = set(declared.get("workflows") or [])
    observed = set(graph["workflows"])
    declared_constraints = declared.get("constraints") or {}
    constraint_drift: list[str] = []
    for name, expected in declared_constraints.items():
        observed_value = graph["constraints"].get(name)
        if expected in {"required", "present"} and observed_value != "present":
            constraint_drift.append(name)
    missing_workflows = sorted(declared_workflows - observed)
    extra_workflows = sorted(observed - declared_workflows)
    ttl = emit_application_ttl(graph)
    return {
        "application": declared.get("id"),
        "graph": graph,
        "graph_ttl": ttl,
        "missing_workflows": missing_workflows,
        "extra_workflows": extra_workflows,
        "constraint_drift": constraint_drift,
        "drift": bool(missing_workflows or constraint_drift),
    }
