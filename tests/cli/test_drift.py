from __future__ import annotations

from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.drift import attach_drift, drift_for_path
from agentctl.intent import intent_for_path
from agentctl.review import classify_change
from agentctl.task_lifecycle import sync_contract
from agentctl.verify import load_task_contract
from control_kernel.events import ingest_reported_event
from control_kernel.workspace import Workspace


def _contract(
    path: Path,
    *,
    required: list[str],
    occurrence: str = "session:drift-1",
    task_id: str = "task:password-reset",
) -> Path:
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": task_id},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "reset passwords",
            "required": required,
            "occurrence": occurrence,
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _workspace(tmp_path: Path) -> Workspace:
    ws = Workspace(tmp_path / "ws")
    path = _contract(
        tmp_path / "task.yaml",
        required=["existing sessions revoked", "token single-use"],
    )
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    return ws


def test_session_write_is_not_drift(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    intent = intent_for_path("src/auth/session.py", records=ws.records)
    hit = drift_for_path("src/auth/session.py", intent=intent, records=ws.records)
    assert hit is None


def test_billing_write_is_task_drift(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    intent = intent_for_path("billing/invoices.py", records=ws.records)
    hit = drift_for_path(
        "billing/invoices.py",
        intent=intent,
        records=ws.records,
        relation="UNEXPLAINED",
    )
    assert hit is not None
    assert hit["task"] == "task:password-reset"
    assert hit["reason"] == "outside_task"


def test_test_file_is_not_drift(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    row = classify_change("tests/test_reset.py", records=ws.records, root=tmp_path)
    hit = drift_for_path(
        "tests/test_reset.py",
        intent=row,
        records=ws.records,
        relation=row["relation"],
    )
    assert hit is None


def test_no_active_task_is_not_drift(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    intent = intent_for_path("billing/invoices.py", records=ws.records)
    hit = drift_for_path("billing/invoices.py", intent=intent, records=ws.records)
    assert hit is None


def test_watch_changes_shows_task_drift(tmp_path: Path, capsys) -> None:
    ws = _workspace(tmp_path)
    ingest_reported_event(
        ws.records,
        {
            "type": "artifact.changed",
            "path": "billing/invoices.py",
            "occurrence": "session:drift-1",
            "actor": "agent:coder",
        },
    )
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "watch",
            "--session",
            "session:drift-1",
            "--changes",
        ]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "TASK DRIFT" in text
    assert "CONFIRM" in text
    assert "billing/invoices.py" in text
    assert "OUT OF SCOPE" not in text


def test_watch_in_scope_write_has_no_drift(tmp_path: Path, capsys) -> None:
    ws = _workspace(tmp_path)
    ingest_reported_event(
        ws.records,
        {
            "type": "artifact.changed",
            "path": "src/auth/session.py",
            "occurrence": "session:drift-1",
            "actor": "agent:coder",
        },
    )
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "watch",
            "--session",
            "session:drift-1",
            "--changes",
        ]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "TASK DRIFT" not in text
    assert "src/auth/session.py" in text


def test_drift_does_not_write_authorize_decisions(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    event = {
        "type": "artifact.changed",
        "target": "billing/invoices.py",
        "payload": {"path": "billing/invoices.py"},
    }
    attach_drift(event, records=ws.records)
    with ws.records._tx() as conn:
        count = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    assert count == 0
