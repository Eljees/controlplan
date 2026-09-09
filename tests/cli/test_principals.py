from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path

from agentctl.cli import main


def _stdout(argv: list[str]) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(argv)
    assert code == 0
    return buf.getvalue()


def test_cli_user_and_agent_create_without_demo(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init"]) == 0
    created = _stdout(["--root", str(root), "user", "create", "--name", "owner"])
    assert "user:owner" in created
    assert "action=created" in created
    assert main(["--root", str(root), "user", "create", "--name", "owner"]) == 1
    again = _stdout(["--root", str(root), "user", "--name", "owner"])
    assert "action=unchanged" in again
    agent = _stdout(
        [
            "--root",
            str(root),
            "agent",
            "create",
            "--name",
            "coder",
            "--serves",
            "user:owner",
        ]
    )
    assert "agent:coder" in agent
    assert "serves=user:owner" in agent
    assert main(["--root", str(root), "agent", "create", "--name", "coder", "--serves", "owner"]) == 1
    users = _stdout(["--root", str(root), "get", "users"])
    assert "user:owner" in users
    agents = _stdout(["--root", str(root), "get", "agents"])
    assert "agent:coder" in agents
    assert "serves=user:owner" in agents
    described = json.loads(_stdout(["--root", str(root), "describe", "agent:coder"]))
    assert described["id"] == "agent:coder"
    assert described["serves"] == "user:owner"


def test_cli_agent_refuses_missing_user_and_missing_serves(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init"]) == 0
    assert main(["--root", str(root), "agent", "create", "--name", "coder", "--serves", "user:owner"]) == 1
    assert main(["--root", str(root), "agent", "--name", "coder"]) == 1
    assert main(["--root", str(root), "user", "--name", "owner"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "agent",
                "--name",
                "coder",
                "--serves",
                "owner",
            ]
        )
        == 0
    )
    listed = json.loads(_stdout(["--root", str(root), "get", "agents", "--format", "json"]))
    assert listed[0]["serves"] == "user:owner"
