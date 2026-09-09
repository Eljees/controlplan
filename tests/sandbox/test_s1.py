from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agent_sandbox.backend import SandboxUnavailable, select_backend
from agent_sandbox.contract import SandboxContractError, compile_contract, load_contract
from agent_sandbox.coverage import ADAPTER_COVERAGE, render_coverage
from agent_sandbox.gvisor import GVisorSandbox
from agent_sandbox.linux.bubblewrap import LinuxNativeSandbox
from agent_sandbox.lima.backend import LimaSandbox
from agent_sandbox.oci import OCISandbox
from agent_sandbox.service import plan_sandbox
from agentctl.cli import main


ROOT = Path(__file__).resolve().parents[2]


def _git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@t"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True, capture_output=True)
    (repo / "README").write_text("x\n", encoding="utf-8")
    subprocess.run(["git", "add", "README"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "i"], cwd=repo, check=True, capture_output=True)
    return repo


def test_default_contract_is_s1_deny_network() -> None:
    doc = load_contract(ROOT / "contracts" / "sandbox.yaml")
    compiled = compile_contract(doc, worktree="/tmp/workspace")
    assert compiled.level == "S1"
    assert compiled.network == "deny"
    assert compiled.host_home == "hidden"
    assert compiled.environment_inherit is False
    assert compiled.secrets == []
    assert compiled.resources_enforced is False


def test_s1_rejects_env_inherit() -> None:
    with pytest.raises(SandboxContractError):
        compile_contract(
            {"kind": "SandboxContract", "spec": {"level": "S1", "environment": {"inherit": True}}},
            worktree="/tmp/ws",
        )


def test_s1_rejects_visible_host_home() -> None:
    with pytest.raises(SandboxContractError):
        compile_contract(
            {"kind": "SandboxContract", "spec": {"level": "S1", "filesystem": {"host_home": "visible"}}},
            worktree="/tmp/ws",
        )


def test_bwrap_argv_hides_home_and_denies_network(tmp_path: Path) -> None:
    compiled = compile_contract(worktree=tmp_path / "ws", network="deny")
    argv = LinuxNativeSandbox().argv(compiled, ["true"])
    assert "--unshare-all" in argv
    assert "--share-net" not in argv
    assert "--bind" in argv
    assert "/workspace" in argv
    assert str(Path.home()) not in argv
    assert ".ssh" not in " ".join(argv)
    assert "docker.sock" not in " ".join(argv)
    assert "--clearenv" in argv


def test_network_on_is_labeled_unrestricted(tmp_path: Path) -> None:
    compiled = compile_contract(worktree=tmp_path / "ws", network="allow")
    argv = LinuxNativeSandbox().argv(compiled, ["true"])
    assert "--share-net" in argv


def test_lima_wraps_linux_argv(tmp_path: Path) -> None:
    compiled = compile_contract(worktree=tmp_path / "ws")
    argv = LimaSandbox().argv(compiled, ["true"])
    assert argv[:4] == ["limactl", "shell", "agentcontrol", "--"]
    assert "bwrap" in argv[4]


def test_oci_and_gvisor_are_unimplemented() -> None:
    compiled = compile_contract(worktree="/tmp/ws", level="S0")
    assert OCISandbox().available() is False
    assert GVisorSandbox().available() is False
    with pytest.raises(SandboxUnavailable):
        OCISandbox().argv(compiled, ["true"])


def test_coverage_is_honest() -> None:
    text = render_coverage()
    assert ADAPTER_COVERAGE["claude"] == "FULL PROCESS"
    assert ADAPTER_COVERAGE["cursor"] == "TOOL-LEVEL / WORKSPACE-LEVEL"
    assert "GUI process" in text or "editor Write" in text


def test_plan_cli_does_not_require_bwrap(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    code = main(
        [
            "--root",
            str(tmp_path / "ac"),
            "sandbox",
            "plan",
            "--repo",
            str(repo),
            "--task",
            "task:demo",
            "--backend",
            "linux",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "Host home             HIDDEN" in out
    assert "Network               DENIED" in out
    assert "FULL PROCESS" in out


def test_s0_execute_is_host(tmp_path: Path) -> None:
    compiled = compile_contract(worktree=tmp_path, level="S0")
    backend = select_backend("S0")
    instance = backend.create(compiled)
    result = backend.execute(instance, [sys.executable, "-c", "print(2)"])
    assert result["returncode"] == 0


def test_agentd_does_not_import_sandbox() -> None:
    for path in (ROOT / "src" / "agentd").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "agent_sandbox" not in text
        assert "bwrap" not in text


def _bwrap_unshare_works() -> bool:
    if shutil.which("bwrap") is None:
        return False
    completed = subprocess.run(
        ["bwrap", "--unshare-all", "--die-with-parent", "--dev", "/dev", "--tmpfs", "/tmp", "--", "true"],
        capture_output=True,
        check=False,
    )
    return completed.returncode == 0


@pytest.mark.skipif(not _bwrap_unshare_works(), reason="bwrap net namespace not permitted")
def test_live_s1_hides_host_home(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)
    payload = plan_sandbox(
        repo=repo,
        root=tmp_path / "ac",
        task="task:live",
        persist=True,
        backend_name="linux",
    )
    backend = LinuxNativeSandbox()
    probe = [
        "python3",
        "-c",
        "import os, pathlib; print('HOME', os.environ.get('HOME')); "
        "print('USERS', pathlib.Path('/Users').exists()); "
        "print('SSH', pathlib.Path.home().joinpath('.ssh').exists()); "
        "print('WS', pathlib.Path('/workspace/README').exists())",
    ]
    result = backend.execute(payload["instance"], probe)
    assert result["returncode"] == 0, result.get("stderr")
    out = result.get("stdout") or ""
    assert "HOME /workspace" in out
    assert "SSH False" in out
    assert "WS True" in out
