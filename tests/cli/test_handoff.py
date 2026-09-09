from __future__ import annotations

from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.decisions import record_decision
from agentctl.handoff import build_handoff
from agentctl.task_lifecycle import sync_contract
from agentctl.verify import load_task_contract
from control_kernel.events import ingest_reported_event
from control_kernel.workspace import Workspace


def _workspace(tmp_path: Path) -> tuple[Workspace, Path]:
    ws = Workspace(tmp_path / "ws")
    path = tmp_path / "task.yaml"
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": "task:password-reset"},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "reset passwords",
            "required": ["existing sessions revoked", "token single-use"],
            "occurrence": "session:handoff-1",
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    ingest_reported_event(
        ws.records,
        {
            "type": "artifact.changed",
            "path": "src/auth/session.py",
            "occurrence": "session:handoff-1",
            "actor": "agent:coder",
        },
    )
    record_decision(
        ws.records,
        statement="Revoke sessions on reset",
        why="Stolen laptop",
        task="task:password-reset",
        actor="agent:coder",
        decision_id="revoke-on-reset",
    )
    return ws, path


def test_handoff_includes_status_files_decs_seq(tmp_path: Path) -> None:
    ws, _path = _workspace(tmp_path)
    bundle = build_handoff(ws, task="task:password-reset", session="session:handoff-1")
    assert bundle["task"] == "task:password-reset"
    assert bundle["status"]
    assert "src/auth/session.py" in bundle["changed_files"]
    assert bundle["last_seq"] >= 1
    assert any(row["id"] == "dec:revoke-on-reset" for row in bundle["decisions"])
    unresolved = [row["statement"] for row in bundle["unresolved"]]
    assert "existing sessions revoked" in unresolved


def test_handoff_cli_markdown(tmp_path: Path, capsys) -> None:
    _workspace(tmp_path)
    code = main(["--root", str(tmp_path / "ws"), "handoff", "--task", "task:password-reset"])
    assert code == 0
    text = capsys.readouterr().out
    assert "# Control Plan handoff" in text
    assert "task:password-reset" in text
    assert "Last seq" in text
    assert "dec:revoke-on-reset" in text
    assert "src/auth/session.py" in text
