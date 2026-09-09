"""Sandbox lifecycle used by agent-sandbox and agentctl. Never imported by agentd."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agent_sandbox.backend import SandboxUnavailable, select_backend
from agent_sandbox.contract import CompiledSandbox, compile_contract, load_contract
from agent_sandbox.coverage import render_coverage
from agent_sandbox.persist import list_instances, load_instance, save_instance
from agent_sandbox.render import render_plan
from agent_sandbox.worktree import WorktreeError, create_worktree, remove_worktree, worktree_path


def parse_env(rows: list[str] | None) -> dict[str, str]:
    env: dict[str, str] = {}
    for row in rows or []:
        if "=" not in row:
            raise SandboxUnavailable(f"invalid --env {row}")
        key, value = row.split("=", 1)
        env[key] = value
    return env


def compile_from_args(
    *,
    repo: Path,
    task: str,
    contract: Path | None,
    level: str | None,
    network: bool,
    env: list[str] | None,
    create_tree: bool,
) -> tuple[CompiledSandbox, dict[str, Any]]:
    tree = create_worktree(repo, task) if create_tree else {
        "path": str(worktree_path(repo, task)),
        "created": False,
        "mode": "worktree",
    }
    compiled = compile_contract(
        load_contract(contract),
        worktree=tree["path"],
        network="allow" if network else "deny",
        env=parse_env(env),
        level=level,
    )
    return compiled, tree


def plan_sandbox(
    *,
    repo: Path,
    root: Path,
    task: str,
    contract: Path | None = None,
    level: str | None = None,
    network: bool = False,
    env: list[str] | None = None,
    backend_name: str | None = None,
    persist: bool = False,
) -> dict[str, Any]:
    compiled, tree = compile_from_args(
        repo=repo,
        task=task,
        contract=contract,
        level=level,
        network=network,
        env=env,
        create_tree=persist,
    )
    backend = select_backend(compiled.level, prefer=backend_name)
    plan = backend.plan(compiled)
    instance = backend.create(compiled)
    instance.extra = {"task": task, "worktree": tree}
    plan["instance_id"] = instance.id
    if persist:
        save_instance(root, instance)
    return {
        "instance": instance,
        "plan": plan,
        "compiled": compiled,
        "text": render_plan(compiled, plan, task=task),
    }


def run_sandbox(
    *,
    repo: Path,
    root: Path,
    command: list[str],
    sandbox_id: str | None = None,
    task: str = "task:sandbox",
    contract: Path | None = None,
    level: str | None = None,
    network: bool = False,
    env: list[str] | None = None,
    backend_name: str | None = None,
) -> dict[str, Any]:
    if sandbox_id:
        instance = load_instance(root, sandbox_id)
        backend = select_backend(instance.compiled.level, prefer=backend_name or _prefer(instance.backend))
        result = backend.execute(instance, command)
        return result
    payload = plan_sandbox(
        repo=repo,
        root=root,
        task=task,
        contract=contract,
        level=level,
        network=network,
        env=env,
        backend_name=backend_name,
        persist=True,
    )
    backend = select_backend(payload["compiled"].level, prefer=backend_name)
    return backend.execute(payload["instance"], command)


def destroy_sandbox(*, repo: Path, root: Path, sandbox_id: str | None, task: str | None) -> None:
    if sandbox_id:
        instance = load_instance(root, sandbox_id)
        remove_worktree(repo, Path(instance.compiled.workspace).name)
        return
    if task:
        remove_worktree(repo, task)


def _prefer(backend: str) -> str | None:
    if backend == "linux-bubblewrap":
        return "linux"
    if backend in {"lima", "none", "oci", "gvisor"}:
        return backend
    return None
