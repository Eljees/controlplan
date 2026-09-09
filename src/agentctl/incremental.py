from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from agentctl.verify import CRITICAL, load_task_contract

COMPONENT_HINTS = {
    "reset": "password-reset",
    "session": "session-lifecycle",
    "auth": "session-lifecycle",
    "user": "session-lifecycle",
    "tenant": "tenant-isolation",
    "admin": "authentication",
}

WORKFLOW_REQUIREMENTS: dict[str, list[str]] = {
    "password-reset": [
        "reset request exists",
        "reset email sent",
        "token expiry <= 30 minutes",
        "token single-use",
        "password can change",
        "old password fails",
        "existing sessions revoked",
    ],
    "session-lifecycle": [
        "email verified",
        "login allowed",
        "existing sessions revoked",
    ],
    "tenant-isolation": ["tenant isolation"],
    "authentication": ["protected routes authenticated"],
}

DEFAULT_CALL_GRAPH_DEPTH = 4
DEFAULT_CALL_GRAPH_MAX_FILES = 200
_SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".git", "site-packages", "dist", "build"}


def component_for(path: str | Path) -> str:
    name = Path(path).stem.lower()
    for hint, workflow in COMPONENT_HINTS.items():
        if hint in name:
            return f"{workflow}:{name}"
    return f"module:{name}"


def workflow_for(path: str | Path) -> str | None:
    name = Path(path).stem.lower()
    for hint, workflow in COMPONENT_HINTS.items():
        if hint in name:
            return workflow
    return None


def plan_incremental(
    changed: list[str],
    *,
    contract_path: str | Path | None = None,
    required: list[str] | None = None,
    root: str | Path | None = None,
    depth: int = DEFAULT_CALL_GRAPH_DEPTH,
) -> dict[str, Any]:
    """file → AST component → workflow → requirement. Never a full-repo rescan."""
    files = expand_call_graph(changed, root, depth=depth)
    components = sorted({component_for(item) for item in files})
    workflows = sorted({wf for item in files if (wf := workflow_for(item))})
    requirements: list[str] = []
    for workflow in workflows:
        requirements.extend(WORKFLOW_REQUIREMENTS.get(workflow, []))
    required_list = list(required) if required is not None else None
    if required_list is None and contract_path is not None:
        contract = load_task_contract(contract_path)
        required_list = list(contract["required"])
    if required_list is not None:
        wanted = set(required_list)
        requirements = [item for item in requirements if item in wanted] or list(required_list)
    critical = [item for item in requirements if any(marker in item.lower() for marker in CRITICAL)]
    return {
        "files": files,
        "components": components,
        "workflows": workflows,
        "requirements": requirements,
        "critical": critical,
        "call_graph": [item for item in files if item not in changed],
    }


def expand_call_graph(
    changed: list[str],
    root: str | Path | None,
    *,
    depth: int = DEFAULT_CALL_GRAPH_DEPTH,
    max_files: int = DEFAULT_CALL_GRAPH_MAX_FILES,
) -> list[str]:
    """Follow local Python imports/calls from changed files to a fixpoint.

    Resolution is package-aware: ``from app.auth import x``, ``from ..auth import
    x``, and ``import app.auth as a`` all resolve through the project's package
    roots (``root``, ``root/src``, and any ``__init__.py`` chain above the file).
    The walk stops at ``depth`` hops or ``max_files`` files, whichever is first,
    so a change in a leaf never becomes a full-repo rescan. Only modules whose
    imported names are actually *called* in the changed file are followed; a bare
    import that is never used does not fan out.
    """
    ordered: list[str] = []
    seen: set[str] = set()
    base = Path(root) if root is not None else None

    def add(item: str) -> bool:
        path = Path(item)
        if base is not None and not path.is_absolute():
            path = base / path
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key in seen:
            return False
        seen.add(key)
        ordered.append(item)
        return True

    for item in changed:
        add(item)
    if base is None:
        return ordered
    frontier = list(ordered)
    for _hop in range(max(depth, 0)):
        next_frontier: list[str] = []
        for item in frontier:
            if len(ordered) >= max_files:
                return ordered
            path = Path(item)
            if not path.is_absolute():
                path = base / item
            if path.suffix != ".py" or not path.exists():
                continue
            for target in _called_local_modules(path, base):
                if len(ordered) >= max_files:
                    return ordered
                if add(str(target)):
                    next_frontier.append(str(target))
        if not next_frontier:
            break
        frontier = next_frontier
    return ordered


def _package_roots(path: Path, base: Path) -> list[Path]:
    """Directories that behave like sys.path entries for this file."""
    roots: list[Path] = []
    top = path.parent
    while (top / "__init__.py").exists() and top.parent != top:
        top = top.parent
    for candidate in (top, base, base / "src", base / "app", path.parent):
        resolved = candidate.resolve()
        if resolved not in roots and resolved.is_dir():
            roots.append(resolved)
    return roots


def _resolve_module(dotted: str, *, level: int, path: Path, base: Path) -> Path | None:
    parts = [part for part in dotted.split(".") if part]
    candidates: list[Path] = []
    if level:
        anchor = path.parent
        for _ in range(level - 1):
            anchor = anchor.parent
        candidates.append(anchor.joinpath(*parts).with_suffix(".py") if parts else anchor / "__init__.py")
        candidates.append(anchor.joinpath(*parts, "__init__.py"))
    else:
        for root in _package_roots(path, base):
            for cut in range(len(parts)):
                sub = parts[cut:]
                candidates.append(root.joinpath(*sub).with_suffix(".py"))
                candidates.append(root.joinpath(*sub, "__init__.py"))
    for candidate in candidates:
        if candidate.exists() and candidate.is_file() and not any(part in _SKIP_DIRS for part in candidate.parts):
            return candidate
    return None


def _called_local_modules(path: Path, base: Path) -> list[Path]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError):
        return []
    aliases: dict[str, Path] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module_path = _resolve_module(node.module or "", level=node.level, path=path, base=base)
            for alias in node.names:
                # ``from pkg import submodule`` — the name itself may be a module.
                sub_path = _resolve_module(
                    f"{node.module}.{alias.name}" if node.module else alias.name,
                    level=node.level,
                    path=path,
                    base=base,
                )
                target = sub_path or module_path
                if target is not None:
                    aliases[alias.asname or alias.name] = target
        elif isinstance(node, ast.Import):
            for alias in node.names:
                module_path = _resolve_module(alias.name, level=0, path=path, base=base)
                if module_path is not None:
                    aliases[alias.asname or alias.name.split(".")[0]] = module_path
    used: list[Path] = []
    for node in ast.walk(tree):
        callee: str | None = None
        if isinstance(node, ast.Call):
            func = node.func
            while isinstance(func, ast.Attribute):
                func = func.value
            if isinstance(func, ast.Name):
                callee = func.id
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            callee = node.value.id  # ``module.CONSTANT`` still couples the files
        if callee and callee in aliases:
            target = aliases[callee]
            if target.resolve() != path.resolve() and target not in used:
                used.append(target)
    return used
