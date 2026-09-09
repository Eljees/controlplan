from __future__ import annotations

import json
from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.explain import explain_file, explain_requirement
from agentctl.task_lifecycle import apply_verify, sync_contract
from agentctl.verify import load_task_contract
from control_kernel.events import ingest_reported_event
from control_kernel.workspace import Workspace


def _workspace(tmp_path: Path) -> tuple[Workspace, Path]:
    ws = Workspace(tmp_path / "ws")
    path = tmp_path / "task.yaml"
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": "task:suspension"},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "implement user suspension",
            "required": ["suspension persisted", "existing sessions revoked", "api tokens denied"],
            "occurrence": "session:explain-1",
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    apply_verify(ws.records, contract, path.read_text(encoding="utf-8"), "PARTIAL")
    ws.records.set_runtime(
        "last_verify",
        json.dumps(
            {
                "task": "task:suspension",
                "result": "PARTIAL",
                "failed": ["api tokens denied"],
                "unknown": ["existing sessions revoked"],
            }
        ),
    )
    ingest_reported_event(
        ws.records,
        {
            "type": "artifact.changed",
            "path": "src/auth/session.py",
            "occurrence": "session:explain-1",
            "actor": "agent:coder",
        },
    )
    ingest_reported_event(
        ws.records,
        {
            "type": "test.completed",
            "name": "test_existing_session_after_suspend",
            "exit_code": 1,
            "occurrence": "session:explain-1",
            "actor": "agent:coder",
        },
    )
    ingest_reported_event(
        ws.records,
        {
            "type": "authorization.decided",
            "tool": "write_file",
            "target": "src/auth/session.py",
            "decision": "ALLOW",
            "occurrence": "session:explain-1",
            "actor": "agent:coder",
        },
    )
    ws.records.upsert_finding(
        {
            "id": "finding:session-survives",
            "severity": "HIGH",
            "category": "suspension-not-enforced",
            "path": "src/auth/session.py",
            "expected": "existing sessions revoked",
            "observed": "prior session still valid after suspend",
        }
    )
    return ws, path


def test_explain_requirement_joins_files_tests_findings_agent(tmp_path: Path) -> None:
    ws, _ = _workspace(tmp_path)
    bundle = explain_requirement(ws, "existing sessions revoked", task_id="task:suspension")
    assert bundle["requirement"] == "existing sessions revoked"
    assert bundle["status"] == "UNKNOWN"
    assert bundle["task"] == "task:suspension"
    assert bundle["agent"] == "agent:coder"
    assert "src/auth/session.py" in bundle["files"]
    assert "test_existing_session_after_suspend" in bundle["tests"]
    assert any(row.get("id") == "finding:session-survives" for row in bundle["findings"])
    assert bundle["actions"]


def test_explain_cli_requirement(tmp_path: Path, capsys) -> None:
    _workspace(tmp_path)
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "explain",
            "--requirement",
            "existing sessions revoked",
            "--task",
            "task:suspension",
        ]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "REQUIREMENT" in text
    assert "existing sessions revoked" in text
    assert "STATUS" in text
    assert "src/auth/session.py" in text
    assert "test_existing_session_after_suspend" in text
    assert "finding:session-survives" in text or "HIGH" in text
    assert "agent:coder" in text


def test_explain_file_shows_why_this_changed(tmp_path: Path, capsys) -> None:
    _workspace(tmp_path)
    bundle = explain_file(Workspace(tmp_path / "ws"), "src/auth/session.py", task_id="task:suspension")
    assert bundle["path"] == "src/auth/session.py"
    assert "existing sessions revoked" in bundle["requirements"]
    assert bundle["relation"] == "DIRECT"
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "explain",
            "--file",
            "src/auth/session.py",
            "--task",
            "task:suspension",
        ]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "WHY THIS FILE CHANGED" in text
    assert "REQ:" in text or "existing sessions revoked" in text
    assert "DIRECT" in text
