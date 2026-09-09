"""Persist sandbox instances under .agentcontrol/sandboxes. Observer files only."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_sandbox.backend import SandboxInstance
from agent_sandbox.contract import CompiledSandbox, compile_contract


def instance_dir(root: Path, sandbox_id: str) -> Path:
    slug = sandbox_id.replace("sbx:", "")
    return Path(root) / "sandboxes" / slug


def save_instance(root: Path, instance: SandboxInstance) -> Path:
    dest = instance_dir(root, instance.id)
    dest.mkdir(parents=True, exist_ok=True)
    payload = {
        "id": instance.id,
        "backend": instance.backend,
        "pid": instance.pid,
        "compiled": _compiled_to_dict(instance.compiled),
        "extra": instance.extra,
    }
    path = dest / "instance.json"
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def load_instance(root: Path, sandbox_id: str) -> SandboxInstance:
    path = instance_dir(root, sandbox_id) / "instance.json"
    if not path.is_file():
        raise FileNotFoundError(sandbox_id)
    payload = json.loads(path.read_text(encoding="utf-8"))
    compiled = compile_contract(
        {
            "kind": "SandboxContract",
            "metadata": {"id": payload["compiled"]["profile"]},
            "spec": {
                "level": payload["compiled"]["level"],
                "filesystem": {
                    "host_home": payload["compiled"]["host_home"],
                    "read_only": payload["compiled"].get("read_only") or [],
                    "hidden": payload["compiled"].get("hidden") or [],
                },
                "network": {"default": payload["compiled"]["network"]},
                "processes": {
                    "isolated": payload["compiled"]["processes_isolated"],
                    "max": payload["compiled"]["process_max"],
                },
                "resources": {
                    "cpu": payload["compiled"]["cpu"],
                    "memory": payload["compiled"]["memory"],
                    "disk": payload["compiled"]["disk"],
                },
                "environment": {"inherit": payload["compiled"]["environment_inherit"]},
                "secrets": payload["compiled"].get("secrets") or [],
                "devices": {"default": payload["compiled"]["devices"]},
                "git": {"mode": payload["compiled"]["git_mode"]},
            },
        },
        worktree=payload["compiled"]["workspace"],
        env=payload["compiled"].get("env") or {},
        level=payload["compiled"]["level"],
        network=payload["compiled"]["network"],
    )
    return SandboxInstance(
        id=payload["id"],
        compiled=compiled,
        backend=payload["backend"],
        pid=payload.get("pid"),
        extra=payload.get("extra") or {},
    )


def list_instances(root: Path) -> list[dict[str, Any]]:
    base = Path(root) / "sandboxes"
    if not base.is_dir():
        return []
    rows = []
    for path in sorted(base.glob("*/instance.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        rows.append(
            {
                "id": payload.get("id"),
                "backend": payload.get("backend"),
                "workspace": (payload.get("compiled") or {}).get("workspace"),
            }
        )
    return rows


def _compiled_to_dict(compiled: CompiledSandbox) -> dict[str, Any]:
    return {
        "profile": compiled.profile,
        "level": compiled.level,
        "workspace": compiled.workspace,
        "workspace_inside": compiled.workspace_inside,
        "network": compiled.network,
        "host_home": compiled.host_home,
        "environment_inherit": compiled.environment_inherit,
        "env": compiled.env,
        "secrets": compiled.secrets,
        "processes_isolated": compiled.processes_isolated,
        "process_max": compiled.process_max,
        "cpu": compiled.cpu,
        "memory": compiled.memory,
        "disk": compiled.disk,
        "devices": compiled.devices,
        "git_mode": compiled.git_mode,
        "resources_enforced": compiled.resources_enforced,
        "hidden": list(compiled.hidden),
        "read_only": list(compiled.read_only),
    }
