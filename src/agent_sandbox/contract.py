"""SandboxContract — containment policy, not canonical authorization.

Effective action = allowed by authorize() AND permitted by the sandbox.
Do not put this graph in EntityStore.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_PROFILE = "sandbox:default-coding"
WORKSPACE_INSIDE = "/workspace"
HIDDEN_HOME_PATHS = ("~/.ssh", "~/.aws", "~/.config", "~/.gnupg", "~/.npmrc")
FORBIDDEN_BINDS = (
    "/home",
    "/root",
    "/Users",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/private/var/run/docker.sock",
)


class SandboxContractError(ValueError):
    """Invalid SandboxContract."""


@dataclass
class CompiledSandbox:
    profile: str
    level: str
    workspace: str
    workspace_inside: str
    network: str
    host_home: str
    environment_inherit: bool
    env: dict[str, str]
    secrets: list[str]
    processes_isolated: bool
    process_max: int
    cpu: str
    memory: str
    disk: str
    devices: str
    git_mode: str
    resources_enforced: bool
    hidden: tuple[str, ...] = field(default_factory=tuple)
    read_only: tuple[str, ...] = field(default_factory=tuple)


def load_contract(path: str | Path | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else _default_contract_path()
    if not target.is_file():
        return default_contract_doc()
    doc = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    if not isinstance(doc, dict):
        raise SandboxContractError("SandboxContract must be a mapping")
    return doc


def default_contract_doc() -> dict[str, Any]:
    return {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "SandboxContract",
        "metadata": {"id": DEFAULT_PROFILE},
        "spec": {
            "level": "S1",
            "filesystem": {
                "workspace": "read_write",
                "host_home": "hidden",
                "read_only": ["/usr", "/bin", "/lib", "/lib64", "/sbin"],
                "hidden": list(HIDDEN_HOME_PATHS),
            },
            "network": {"default": "deny"},
            "processes": {"isolated": True, "max": 128},
            "resources": {"cpu": "4", "memory": "8Gi", "disk": "10Gi"},
            "environment": {"inherit": False},
            "secrets": [],
            "devices": {"default": "deny"},
            "git": {"mode": "worktree"},
        },
    }


def compile_contract(
    doc: dict[str, Any] | None = None,
    *,
    worktree: str | Path,
    network: str | None = None,
    env: dict[str, str] | None = None,
    level: str | None = None,
) -> CompiledSandbox:
    payload = doc or default_contract_doc()
    kind = str(payload.get("kind") or "")
    if kind and kind != "SandboxContract":
        raise SandboxContractError(f"kind must be SandboxContract, not {kind}")
    spec = payload.get("spec") or {}
    if not isinstance(spec, dict):
        raise SandboxContractError("spec must be a mapping")
    fs = spec.get("filesystem") or {}
    net = spec.get("network") or {}
    procs = spec.get("processes") or {}
    resources = spec.get("resources") or {}
    environment = spec.get("environment") or {}
    devices = spec.get("devices") or {}
    git = spec.get("git") or {}
    profile = str((payload.get("metadata") or {}).get("id") or DEFAULT_PROFILE)
    chosen_level = str(level or spec.get("level") or "S1").upper()
    if chosen_level not in {"S0", "S1", "S2", "S3"}:
        raise SandboxContractError(f"unknown sandbox level {chosen_level}")
    net_default = str(network or net.get("default") or "deny").lower()
    if net_default in {"none", "off", "deny", "denied"}:
        net_default = "deny"
    elif net_default in {"on", "allow", "unrestricted"}:
        net_default = "allow"
    else:
        raise SandboxContractError("network.default must be deny or allow")
    host_home = str(fs.get("host_home") or "hidden").lower()
    if host_home != "hidden" and chosen_level != "S0":
        raise SandboxContractError("S1+ host_home must be hidden")
    hidden = tuple(str(item) for item in (fs.get("hidden") or list(HIDDEN_HOME_PATHS)))
    read_only = tuple(str(item) for item in (fs.get("read_only") or []))
    inherit = bool(environment.get("inherit"))
    if inherit and chosen_level != "S0":
        raise SandboxContractError("S1+ must not inherit the host environment")
    secrets = [str(item) for item in (spec.get("secrets") or [])]
    if secrets and chosen_level == "S1":
        raise SandboxContractError("S1 does not inject secrets; pass --env explicitly")
    return CompiledSandbox(
        profile=profile,
        level=chosen_level,
        workspace=str(Path(worktree).resolve()),
        workspace_inside=WORKSPACE_INSIDE,
        network=net_default,
        host_home=host_home,
        environment_inherit=inherit,
        env=dict(env or {}),
        secrets=secrets,
        processes_isolated=bool(procs.get("isolated", True)),
        process_max=int(procs.get("max") or 128),
        cpu=str(resources.get("cpu") or "4"),
        memory=str(resources.get("memory") or "8Gi"),
        disk=str(resources.get("disk") or "10Gi"),
        devices=str(devices.get("default") or "deny"),
        git_mode=str(git.get("mode") or "worktree"),
        resources_enforced=chosen_level in {"S2", "S3"},
        hidden=hidden,
        read_only=read_only,
    )


def _default_contract_path() -> Path:
    return Path(__file__).resolve().parents[2] / "contracts" / "sandbox.yaml"
