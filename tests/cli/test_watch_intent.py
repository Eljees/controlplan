from __future__ import annotations

import json
from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.intent import intent_for_path
from agentctl.task_lifecycle import sync_contract
from agentctl.verify import load_task_contract
from control_kernel.events import ingest_reported_event
from control_kernel.workspace import Workspace


def _write_contract(path: Path, *, required: list[str], occurrence: str = "session:intent-1") -> Path:
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": "task:suspension"},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "implement user suspension",
            "required": required,
            "forbidden": [],
            "occurrence": occurrence,
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _workspace_with_task(tmp_path: Path) -> tuple[Workspace, Path]:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(
        tmp_path / "task.yaml",
        required=["suspension persisted", "existing sessions revoked", "api tokens denied"],
    )
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    return ws, path


def test_intent_intersects_active_task_on_session_file(tmp_path: Path) -> None:
    ws, _ = _workspace_with_task(tmp_path)
    intent = intent_for_path("src/auth/session.py", records=ws.records)
    assert intent["task"] == "task:suspension"
    assert "session-lifecycle" in intent["workflows"]
    assert "existing sessions revoked" in intent["requirements"]
    assert "suspension persisted" not in intent["requirements"]
    assert intent["risk"] == "critical"


def test_intent_maps_reset_file_to_password_reset(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(
        tmp_path / "task.yaml",
        required=["existing sessions revoked", "token single-use", "password can change"],
    )
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    intent = intent_for_path("auth/reset.py", records=ws.records)
    assert "password-reset" in intent["workflows"]
    assert "existing sessions revoked" in intent["requirements"]
    assert intent["risk"] == "critical"


def test_watch_changes_shows_req_workflow_risk(tmp_path: Path, capsys) -> None:
    ws, _ = _workspace_with_task(tmp_path)
    ingest_reported_event(
        ws.records,
        {
            "type": "artifact.changed",
            "path": "src/auth/session.py",
            "occurrence": "session:intent-1",
            "actor": "agent:coder",
        },
    )
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "watch",
            "--session",
            "session:intent-1",
            "--changes",
        ]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "src/auth/session.py" in text
    assert "REQ:" in text
    assert "existing sessions revoked" in text
    assert "workflow:" in text
    assert "session-lifecycle" in text
    assert "risk:" in text
    assert "critical" in text


def test_watch_json_attaches_intent_on_artifact(tmp_path: Path, capsys) -> None:
    ws, _ = _workspace_with_task(tmp_path)
    ingest_reported_event(
        ws.records,
        {
            "type": "artifact.changed",
            "path": "src/auth/session.py",
            "occurrence": "session:intent-1",
            "actor": "agent:coder",
        },
    )
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "watch",
            "--session",
            "session:intent-1",
            "--changes",
            "--format",
            "json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    live = payload["live"]
    assert live
    intent = (live[0].get("payload") or {}).get("intent") or {}
    assert "existing sessions revoked" in intent.get("requirements", [])
    assert "session-lifecycle" in intent.get("workflows", [])
    assert intent.get("risk") == "critical"
