"""S1 Linux backend: Bubblewrap namespaces. Not Landlock/seccomp/cgroups (those are S2)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

from agent_sandbox.backend import (
    SandboxBackend,
    SandboxInstance,
    SandboxUnavailable,
    existing_host_paths,
    which_tool,
)
from agent_sandbox.contract import FORBIDDEN_BINDS, CompiledSandbox, WORKSPACE_INSIDE

RUNTIME_RO = ("/usr", "/bin", "/lib", "/lib64", "/sbin", "/opt")
ETC_RO = ("/etc/ssl", "/etc/ssl/certs", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/hosts")


class LinuxNativeSandbox(SandboxBackend):
    name = "linux-bubblewrap"
    levels = ("S1",)

    def available(self) -> bool:
        return which_tool("bwrap") is not None

    def plan(self, compiled: CompiledSandbox) -> dict[str, Any]:
        argv = self.argv(compiled, ["true"])
        binds = [item for item in argv if item in FORBIDDEN_BINDS or item.endswith("docker.sock")]
        return {
            "backend": self.name,
            "level": compiled.level,
            "available": self.available(),
            "workspace": compiled.workspace,
            "workspace_inside": compiled.workspace_inside,
            "host_home": compiled.host_home,
            "network": compiled.network,
            "processes": "isolated" if compiled.processes_isolated else "host",
            "tmp": "private",
            "secrets": "none" if not compiled.secrets else compiled.secrets,
            "environment_inherit": compiled.environment_inherit,
            "resources_enforced": compiled.resources_enforced,
            "git_mode": compiled.git_mode,
            "forbidden_binds": binds,
            "argv": argv,
            "note": (
                "S1 is Bubblewrap namespaces. Landlock/seccomp/cgroups are S2. "
                "gVisor/VM is S3. Resources in the contract are recorded, not enforced."
            ),
        }

    def argv(self, compiled: CompiledSandbox, command: list[str]) -> list[str]:
        if compiled.level == "S0":
            return list(command)
        if not command:
            raise SandboxUnavailable("sandbox execute needs a command")
        bwrap = which_tool("bwrap") or "bwrap"
        argv = [
            bwrap,
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--hostname",
            "sandbox",
            "--tmpfs",
            "/tmp",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--chdir",
            WORKSPACE_INSIDE,
            "--bind",
            compiled.workspace,
            WORKSPACE_INSIDE,
        ]
        if compiled.network == "allow":
            argv.extend(["--share-net"])
        for host in existing_host_paths(compiled.read_only or RUNTIME_RO):
            if _forbidden(host):
                continue
            argv.extend(["--ro-bind", host, host])
        if compiled.network == "allow":
            for host in existing_host_paths(ETC_RO):
                if _forbidden(host):
                    continue
                argv.extend(["--ro-bind", host, host])
        argv.extend(["--clearenv", "--setenv", "HOME", WORKSPACE_INSIDE, "--setenv", "PATH", "/usr/bin:/bin"])
        for key, value in compiled.env.items():
            argv.extend(["--setenv", key, value])
        argv.extend(["--"] + list(command))
        _assert_no_forbidden(argv, workspace=compiled.workspace)
        return argv

    def execute(self, instance: SandboxInstance, command: list[str]) -> dict[str, Any]:
        if not self.available():
            raise SandboxUnavailable(
                "bwrap not installed. On Linux: install bubblewrap. On macOS: use Lima to run this backend."
            )
        argv = self.argv(instance.compiled, command)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        completed = subprocess.run(argv, env=env, check=False, capture_output=True, text=True)
        return {
            "returncode": completed.returncode,
            "argv": argv,
            "backend": self.name,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }


def _forbidden(path: str) -> bool:
    text = str(Path(path).expanduser())
    home = str(Path.home())
    if text == home or text.startswith(home + os.sep):
        return True
    return any(text == item or text.startswith(item.rstrip("/") + "/") for item in FORBIDDEN_BINDS)


def _assert_no_forbidden(argv: list[str], *, workspace: str) -> None:
    sources: list[str] = []
    for index, token in enumerate(argv):
        if token in {"--bind", "--ro-bind", "--ro-bind-try"} and index + 1 < len(argv):
            sources.append(argv[index + 1])
    for src in sources:
        if src == workspace:
            continue
        if src.endswith("docker.sock"):
            raise SandboxUnavailable("refusing to bind docker.sock")
        if _forbidden(src):
            raise SandboxUnavailable(f"refusing to bind {src}")
        lowered = src.lower()
        if lowered.endswith("/.ssh") or lowered.endswith("/.aws") or "/.ssh/" in lowered or "/.aws/" in lowered:
            raise SandboxUnavailable("refusing to bind credentials directories")
