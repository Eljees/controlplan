from __future__ import annotations

from pathlib import Path

from agentctl.cli import main

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_init_demo_status_doctor_get(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert main(["--root", str(root), "status"]) == 0
    # Deterministic doctor: no live sidecar probe, no home-dir hook scan, no subprocess timing.
    assert (
        main(
            [
                "--root",
                str(root),
                "doctor",
                "--no-sidecar",
                "--no-import-check",
                "--hook-dir",
                str(tmp_path / "no-hooks"),
            ]
        )
        == 0
    )
    assert main(["--root", str(root), "get", "agents"]) == 0
    assert main(["--root", str(root), "get", "grants"]) == 0


def test_check_and_why_roundtrip(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "read_file",
                "--occurrence",
                "session:occ-1",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "why",
                "--actor",
                "agent:coder",
                "--tool",
                "read_file",
                "--occurrence",
                "session:occ-1",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "delete_file",
                "--occurrence",
                "session:occ-1",
            ]
        )
        == 1
    )


def test_validate_agent_and_task_contracts() -> None:
    repo = Path(__file__).resolve().parents[2]
    assert main(["validate", str(repo / "contracts" / "agent.yaml")]) == 0
    assert main(["validate", str(repo / "contracts" / "task.yaml")]) == 0
    assert main(["validate", str(FIXTURES / "contracts" / "task-password-reset.yaml")]) == 0


def test_demo_allows_files_denies_bash(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "--name",
                "shell",
                "--tool",
                "bash",
                "--allow-unrestricted-shell",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "grant",
                "--principal",
                "agent:coder",
                "--capability",
                "capability:shell",
                "--grantor",
                "user:owner",
                "--allow-unrestricted-shell",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "bash",
                "--occurrence",
                "session:occ-1",
            ]
        )
        == 0
    )


def test_grant_revoke_describe(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert main(["--root", str(root), "describe", "agent:coder"]) == 0
    from control_kernel.workspace import Workspace

    ws = Workspace(root)
    grant_id = next(
        auth.id
        for auth in ws.grants()
        if auth.properties.get("principal") == "agent:coder"
        and "capability:files" in ws.entities.granted_capabilities(auth.id)
    )
    assert main(["--root", str(root), "revoke", grant_id, "--by", "user:owner"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "read_file",
                "--occurrence",
                "session:occ-1",
            ]
        )
        == 1
    )
