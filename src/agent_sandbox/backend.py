"""SandboxBackend ABC. agentd is not a backend and must not grow execute()."""

from __future__ import annotations

import shutil
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_sandbox.contract import CompiledSandbox

LEVELS = ("S0", "S1", "S2", "S3")


class SandboxError(RuntimeError):
    """Sandbox operation failed."""


class SandboxUnavailable(SandboxError):
    """Requested backend is not present on this host."""


@dataclass
class SandboxInstance:
    id: str
    compiled: CompiledSandbox
    backend: str
    pid: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class SandboxBackend(ABC):
    name = "abstract"
    levels = ("S1",)

    @abstractmethod
    def available(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def plan(self, compiled: CompiledSandbox) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def argv(self, compiled: CompiledSandbox, command: list[str]) -> list[str]:
        raise NotImplementedError

    def create(self, compiled: CompiledSandbox) -> SandboxInstance:
        from uuid import uuid4

        return SandboxInstance(id=f"sbx:{uuid4().hex[:8]}", compiled=compiled, backend=self.name)

    def execute(self, instance: SandboxInstance, command: list[str]) -> dict[str, Any]:
        raise SandboxUnavailable(f"{self.name} execute is not available")

    def terminate(self, instance: SandboxInstance) -> None:
        return None

    def destroy(self, instance: SandboxInstance) -> None:
        return None


class NoneSandbox(SandboxBackend):
    """S0 — authorization only. Current behavior. Not containment."""

    name = "none"
    levels = ("S0",)

    def available(self) -> bool:
        return True

    def plan(self, compiled: CompiledSandbox) -> dict[str, Any]:
        return {
            "backend": self.name,
            "level": "S0",
            "containment": False,
            "note": "Authorization only. Host home, network, and processes are unconstrained.",
        }

    def argv(self, compiled: CompiledSandbox, command: list[str]) -> list[str]:
        return list(command)

    def execute(self, instance: SandboxInstance, command: list[str]) -> dict[str, Any]:
        import subprocess

        completed = subprocess.run(command, cwd=instance.compiled.workspace, check=False, capture_output=True, text=True)
        return {
            "returncode": completed.returncode,
            "argv": command,
            "backend": self.name,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }


class UnimplementedSandbox(SandboxBackend):
    def __init__(self, name: str, level: str) -> None:
        self.name = name
        self.levels = (level,)

    def available(self) -> bool:
        return False

    def plan(self, compiled: CompiledSandbox) -> dict[str, Any]:
        return {
            "backend": self.name,
            "level": compiled.level,
            "available": False,
            "note": f"{self.name} is S2/S3. Not in the S1 product.",
        }

    def argv(self, compiled: CompiledSandbox, command: list[str]) -> list[str]:
        raise SandboxUnavailable(f"{self.name} is not implemented")


def select_backend(level: str, *, prefer: str | None = None) -> SandboxBackend:
    chosen = (level or "S1").upper()
    if prefer == "none" or chosen == "S0":
        return NoneSandbox()
    if prefer == "oci":
        return UnimplementedSandbox("oci", "S2")
    if prefer == "gvisor":
        return UnimplementedSandbox("gvisor", "S3")
    from agent_sandbox.linux.bubblewrap import LinuxNativeSandbox
    from agent_sandbox.lima.backend import LimaSandbox

    linux = LinuxNativeSandbox()
    lima = LimaSandbox()
    if prefer == "lima":
        return lima
    if prefer == "linux" or prefer == "bubblewrap":
        return linux
    if sys.platform.startswith("linux") and linux.available():
        return linux
    if lima.available():
        return lima
    return linux


def which_tool(name: str) -> str | None:
    return shutil.which(name)


def existing_host_paths(candidates: tuple[str, ...] | list[str]) -> list[str]:
    found: list[str] = []
    for item in candidates:
        path = Path(item).expanduser()
        if path.exists():
            found.append(str(path))
    return found
