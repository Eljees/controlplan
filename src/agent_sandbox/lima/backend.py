"""macOS compatibility: run the Linux Bubblewrap backend inside Lima.

Not a second sandbox. Host home must not be mounted into the VM.
"""

from __future__ import annotations

from typing import Any

from agent_sandbox.backend import SandboxBackend, SandboxInstance, SandboxUnavailable, which_tool
from agent_sandbox.contract import CompiledSandbox
from agent_sandbox.linux.bubblewrap import LinuxNativeSandbox

DEFAULT_VM = "agentcontrol"


class LimaSandbox(SandboxBackend):
    name = "lima"
    levels = ("S1",)

    def __init__(self, vm: str = DEFAULT_VM) -> None:
        self.vm = vm
        self.linux = LinuxNativeSandbox()

    def available(self) -> bool:
        return which_tool("limactl") is not None

    def plan(self, compiled: CompiledSandbox) -> dict[str, Any]:
        inner = self.linux.plan(compiled)
        return {
            "backend": self.name,
            "vm": self.vm,
            "available": self.available(),
            "inner": inner,
            "mounts": "none — do not share host home into the VM",
            "note": (
                "Lima runs LinuxNativeSandbox. Same SandboxContract, same bwrap argv. "
                "Disable Lima host mounts. Do not treat Lima as a Mac-native sandbox."
            ),
        }

    def argv(self, compiled: CompiledSandbox, command: list[str]) -> list[str]:
        inner = self.linux.argv(compiled, command)
        return ["limactl", "shell", self.vm, "--"] + inner

    def execute(self, instance: SandboxInstance, command: list[str]) -> dict[str, Any]:
        if not self.available():
            raise SandboxUnavailable("limactl not installed")
        if not self.linux.available():
            raise SandboxUnavailable(
                "Lima VM must have bubblewrap installed; this host has no bwrap. "
                "Install bwrap inside the VM, then rerun."
            )
        raise SandboxUnavailable(
            "Lima execute is plan-ready. Copy or expose only the worktree into the VM "
            "(no host home). Use a Linux host for live S1 execute in this cut."
        )
