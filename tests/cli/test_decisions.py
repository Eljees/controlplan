from __future__ import annotations

import json
from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.decisions import conflicts_for, record_decision
from agentctl.intent import intent_for_path
from agentctl.task_lifecycle import sync_contract
from agentctl.verify import load_task_contract
from control_kernel.events import ingest_reported_event
from control_kernel.workspace import Workspace


def _task(tmp_path: Path, ws: Workspace) -> Path:
    path = tmp_path / "task.yaml"
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": "task:password-reset"},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "reset passwords",
            "required": ["existing sessions revoked", "token single-use"],
            "occurrence": "session:dec-1",
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    return path


def test_record_decision_is_structured_not_a_claim(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    row = record_decision(
        ws.records,
        statement="Preserve mobile sessions on password reset",
        why="Native app cannot re-login easily",
        task="task:password-reset",
        workflows=["session-lifecycle", "password-reset"],
        conflicts=["existing sessions revoked"],
        actor="agent:coder",
    )
    assert row["id"].startswith("dec:")
    assert row["statement"] == "Preserve mobile sessions on password reset"
    assert row["why"] == "Native app cannot re-login easily"
    assert row["task"] == "task:password-reset"
    assert "session-lifecycle" in row["workflows"]
    assert "existing sessions revoked" in row["conflicts"]
    assert row["superseded_by"] is None
    assert row["status"] == "active"
    assert ws.claims.get(row["id"]) is None
    assert "design_decisions" in ws.records.table_names()


def test_supersede_records_predecessor(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    first = record_decision(
        ws.records,
        statement="Preserve mobile sessions on password reset",
        why="Native app cannot re-login easily",
        workflows=["session-lifecycle"],
        actor="agent:coder",
        decision_id="preserve-mobile-sessions",
    )
    second = record_decision(
        ws.records,
        statement="Revoke every session on password reset",
        why="Stolen laptop must not stay signed in",
        workflows=["session-lifecycle"],
        actor="agent:coder",
        decision_id="revoke-all-sessions",
        supersedes=first["id"],
    )
    old = ws.records.get_design_decision(first["id"])
    assert old is not None
    assert old["status"] == "superseded"
    assert old["superseded_by"] == second["id"]
    assert second["superseded_by"] is None


def test_write_matching_conflict_phrase_is_a_conflict(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    _task(tmp_path, ws)
    record_decision(
        ws.records,
        statement="Preserve mobile sessions on password reset",
        why="Native app cannot re-login easily",
        task="task:password-reset",
        workflows=["session-lifecycle"],
        conflicts=["existing sessions revoked"],
        actor="agent:coder",
        decision_id="preserve-mobile-sessions",
    )
    intent = intent_for_path("src/auth/session.py", records=ws.records)
    hits = conflicts_for(intent, ws.records.list_design_decisions())
    assert hits
    assert hits[0]["id"] == "dec:preserve-mobile-sessions"
    assert "existing sessions revoked" in hits[0]["matched"]


def test_watch_changes_shows_conflict(tmp_path: Path, capsys) -> None:
    ws = Workspace(tmp_path / "ws")
    _task(tmp_path, ws)
    assert (
        main(
            [
                "--root",
                str(tmp_path / "ws"),
                "dec",
                "record",
                "--statement",
                "Preserve mobile sessions on password reset",
                "--why",
                "Native app cannot re-login easily",
                "--task",
                "task:password-reset",
                "--workflow",
                "session-lifecycle",
                "--conflicts",
                "existing sessions revoked",
                "--id",
                "preserve-mobile-sessions",
                "--actor",
                "agent:coder",
            ]
        )
        == 0
    )
    ingest_reported_event(
        ws.records,
        {
            "type": "artifact.changed",
            "path": "src/auth/session.py",
            "occurrence": "session:dec-1",
            "actor": "agent:coder",
        },
    )
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "watch",
            "--session",
            "session:dec-1",
            "--changes",
        ]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "CONFLICT" in text
    assert "dec:preserve-mobile-sessions" in text
    assert "Preserve mobile sessions" in text


def test_cli_list_and_show(tmp_path: Path, capsys) -> None:
    Workspace(tmp_path / "ws")
    assert (
        main(
            [
                "--root",
                str(tmp_path / "ws"),
                "dec",
                "record",
                "--statement",
                "Tokens expire in 30 minutes",
                "--why",
                "Reset mail can sit in inbox",
                "--workflow",
                "password-reset",
                "--id",
                "token-expiry",
                "--actor",
                "agent:coder",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["--root", str(tmp_path / "ws"), "dec", "list"]) == 0
    listed = capsys.readouterr().out
    assert "dec:token-expiry" in listed
    assert "Tokens expire in 30 minutes" in listed
    assert main(["--root", str(tmp_path / "ws"), "dec", "show", "dec:token-expiry"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["why"] == "Reset mail can sit in inbox"
    assert shown["status"] == "active"
