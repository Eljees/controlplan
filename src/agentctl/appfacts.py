from __future__ import annotations

import ast
import sys
from pathlib import Path
from typing import Any

from agentctl.routes import extract_routes

_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "site-packages",
    "dist",
    "build",
    ".agentcontrol",
}
_STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {
    "__future__",
    "typing",
    "dataclasses",
    "pathlib",
    "collections",
    "functools",
    "itertools",
    "contextlib",
    "datetime",
    "uuid",
    "json",
    "re",
    "os",
    "sys",
    "sqlite3",
    "http",
    "urllib",
    "email",
    "logging",
    "pytest",
}
_EXTERNAL_LIBS = {
    "requests",
    "httpx",
    "aiohttp",
    "urllib3",
    "boto3",
    "botocore",
    "stripe",
    "openai",
    "anthropic",
    "firebase_admin",
    "google",
    "twilio",
    "sendgrid",
}
_MODEL_BASES = {"Model", "Base", "BaseModel", "Document"}
_MODEL_DECORATORS = {"dataclass", "attrs", "define"}
_SERVICE_SUFFIXES = ("Service", "Client", "Repository", "Store")
FACT_KINDS = (
    "models",
    "services",
    "middleware",
    "dependencies",
    "externals",
    "config",
    "tests",
    "auth_boundaries",
    "endpoints",
)


def iter_python_files(root: str | Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(Path(root).rglob("*.py")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        files.append(path)
    return files


def collect_facts(root: str | Path, *, routes: list[dict[str, Any]] | None = None) -> dict[str, list[dict[str, Any]]]:
    """Deterministic AST facts. Not LLM inference."""
    facts = {kind: [] for kind in FACT_KINDS}
    seen_dep: set[str] = set()
    for path in iter_python_files(root):
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        rel = str(path)
        _collect_from_tree(tree, rel, facts, seen_dep)
        if path.name.startswith("test_") or path.name.endswith("_test.py"):
            facts["tests"].append(_fact("tests", path.stem, rel, 1))
    for route in routes or []:
        item = {
            "kind": "endpoints",
            "name": str(route.get("path") or route.get("function") or ""),
            "file": str(route.get("file") or ""),
            "line": int(route.get("line") or 0),
            "authenticated": bool(route.get("authenticated")),
        }
        facts["endpoints"].append(item)
        if route.get("authenticated"):
            facts["auth_boundaries"].append({**item, "kind": "auth_boundaries"})
    try:
        for route in extract_routes(root):
            item = {
                "kind": "endpoints",
                "name": f"{','.join(route.methods)} {route.path}",
                "file": route.file,
                "line": route.line,
                "authenticated": route.authenticated,
                "auth_basis": route.auth_basis,
            }
            if item not in facts["endpoints"]:
                facts["endpoints"].append(item)
            if route.authenticated:
                facts["auth_boundaries"].append({**item, "kind": "auth_boundaries"})
    except Exception:
        pass
    return facts


def _collect_from_tree(
    tree: ast.AST,
    file: str,
    facts: dict[str, list[dict[str, Any]]],
    seen_dep: set[str],
) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _note_import(alias.name.split(".")[0], file, node.lineno, facts, seen_dep)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            _note_import(node.module.split(".")[0], file, node.lineno, facts, seen_dep)
        elif isinstance(node, ast.ClassDef):
            bases = {child.id for child in node.bases if isinstance(child, ast.Name)}
            decos = set()
            for deco in node.decorator_list:
                if isinstance(deco, ast.Name):
                    decos.add(deco.id)
                elif isinstance(deco, ast.Attribute):
                    decos.add(deco.attr)
                elif isinstance(deco, ast.Call):
                    if isinstance(deco.func, ast.Name):
                        decos.add(deco.func.id)
                    elif isinstance(deco.func, ast.Attribute):
                        decos.add(deco.func.attr)
            if (
                bases & _MODEL_BASES
                or decos & _MODEL_DECORATORS
                or node.name.endswith("Model")
            ):
                facts["models"].append(_fact("models", node.name, file, node.lineno))
            if node.name.endswith(_SERVICE_SUFFIXES):
                facts["services"].append(_fact("services", node.name, file, node.lineno))
            if node.name.endswith("Middleware"):
                facts["middleware"].append(_fact("middleware", node.name, file, node.lineno))
        elif isinstance(node, ast.Call):
            names = _call_names(node)
            if "add_middleware" in names:
                facts["middleware"].append(_fact("middleware", "add_middleware", file, node.lineno))
            if "getenv" in names or "environ" in names:
                facts["config"].append(_fact("config", "os.environ", file, node.lineno))
        elif isinstance(node, ast.Attribute) and node.attr == "environ":
            facts["config"].append(_fact("config", "os.environ", file, getattr(node, "lineno", 0)))


def _note_import(
    name: str,
    file: str,
    line: int,
    facts: dict[str, list[dict[str, Any]]],
    seen_dep: set[str],
) -> None:
    if not name or name in _STDLIB:
        return
    if name not in seen_dep:
        seen_dep.add(name)
        facts["dependencies"].append(_fact("dependencies", name, file, line))
    if name in _EXTERNAL_LIBS:
        facts["externals"].append(_fact("externals", name, file, line))


def _call_names(node: ast.Call) -> set[str]:
    found: set[str] = set()
    func = node.func
    if isinstance(func, ast.Name):
        found.add(func.id)
    elif isinstance(func, ast.Attribute):
        found.add(func.attr)
        if isinstance(func.value, ast.Name):
            found.add(func.value.id)
    return found


def _fact(kind: str, name: str, file: str, line: int) -> dict[str, Any]:
    return {"kind": kind, "name": name, "file": file, "line": line}
