from __future__ import annotations

from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.prcheck import run_pr_check
from agentctl.task_lifecycle import sync_contract
from agentctl.verify import load_task_contract
from control_kernel.workspace import Workspace


def _contract(tmp_path: Path, ws: Workspace) -> Path:
    path = tmp_path / "task.yaml"
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": "task:password-reset"},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "reset passwords",
            "required": ["existing sessions revoked", "token single-use"],
            "occurrence": "session:pr-1",
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    return path


def test_pr_check_holds_without_pass(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _contract(tmp_path, ws)
    contract = load_task_contract(path)
    result = run_pr_check(ws, contract)
    assert result["recommendation"] == "DO NOT MERGE"
    assert result["conclusion"] == "failure"
    assert "DO NOT MERGE" in result["comment"]
    assert "task proof" in result["comment"]


def test_pr_check_cli_github_format(tmp_path: Path, capsys) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _contract(tmp_path, ws)
    comment = tmp_path / "comment.md"
    code = main(
        [
            "--root",
            str(ws.root),
            "pr-check",
            "--contract",
            str(path),
            "--format",
            "github",
            "--comment-out",
            str(comment),
        ]
    )
    assert code == 1
    text = capsys.readouterr().out
    assert "::error title=DO NOT MERGE::" in text
    assert comment.is_file()
    assert "DO NOT MERGE" in comment.read_text(encoding="utf-8")


def test_pr_check_does_not_authorize(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _contract(tmp_path, ws)
    run_pr_check(ws, load_task_contract(path))
    with ws.records._tx() as conn:
        count = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    assert count == 0
