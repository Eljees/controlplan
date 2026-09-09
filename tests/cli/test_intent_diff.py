from __future__ import annotations

import json
from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.review import classify_change
from agentctl.task_lifecycle import apply_verify, sync_contract
from agentctl.verify import load_task_contract
from control_kernel.events import ingest_reported_event
from control_kernel.workspace import Workspace


def _write_contract(path: Path, *, required: list[str], occurrence: str = "session:review-1") -> Path:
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


def _workspace(tmp_path: Path) -> tuple[Workspace, Path]:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(
        tmp_path / "task.yaml",
        required=["suspension persisted", "existing sessions revoked", "api tokens denied"],
    )
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    return ws, path


def test_session_file_is_direct(tmp_path: Path) -> None:
    ws, _ = _workspace(tmp_path)
    row = classify_change("src/auth/session.py", records=ws.records, root=tmp_path)
    assert row["relation"] == "DIRECT"
    assert "existing sessions revoked" in row["requirements"]


def test_test_file_is_test_not_direct(tmp_path: Path) -> None:
    ws, _ = _workspace(tmp_path)
    row = classify_change("tests/test_suspension.py", records=ws.records, root=tmp_path)
    assert row["relation"] == "TEST"


def test_unrelated_billing_file_is_unexplained(tmp_path: Path) -> None:
    ws, _ = _workspace(tmp_path)
    row = classify_change("billing/invoices.py", records=ws.records, root=tmp_path)
    assert row["relation"] == "UNEXPLAINED"
    assert row["requirements"] == []


def test_imported_module_is_dependency(tmp_path: Path) -> None:
    ws, _ = _workspace(tmp_path)
    auth = tmp_path / "src" / "auth"
    auth.mkdir(parents=True)
    (auth / "token_cache.py").write_text("def drop():\n    return None\n", encoding="utf-8")
    (auth / "session.py").write_text(
        "from src.auth.token_cache import drop\n\ndef validate():\n    drop()\n",
        encoding="utf-8",
    )
    changed = ["src/auth/session.py", "src/auth/token_cache.py"]
    cache = classify_change(
        "src/auth/token_cache.py",
        records=ws.records,
        root=tmp_path,
        changed=changed,
    )
    session = classify_change(
        "src/auth/session.py",
        records=ws.records,
        root=tmp_path,
        changed=changed,
    )
    assert session["relation"] == "DIRECT"
    assert cache["relation"] == "DEPENDENCY"


def test_diff_task_groups_relations_and_does_not_say_out_of_scope(
    tmp_path: Path, capsys
) -> None:
    ws, _ = _workspace(tmp_path)
    for path in ("src/auth/session.py", "billing/invoices.py", "tests/test_suspension.py"):
        ingest_reported_event(
            ws.records,
            {
                "type": "artifact.changed",
                "path": path,
                "occurrence": "session:review-1",
                "actor": "agent:coder",
            },
        )
    code = main(
        ["--root", str(tmp_path / "ws"), "diff", "--task", "task:suspension"]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "REVIEW" in text
    assert "DIRECT" in text
    assert "src/auth/session.py" in text
    assert "TEST" in text
    assert "UNEXPLAINED" in text
    assert "billing/invoices.py" in text
    assert "OUT OF SCOPE" not in text
    assert "malicious" not in text.lower()


def test_watch_task_lists_requirement_states(tmp_path: Path, capsys) -> None:
    ws, path = _workspace(tmp_path)
    apply_verify(ws.records, load_task_contract(path), path.read_text(encoding="utf-8"), "PARTIAL")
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
            "occurrence": "session:review-1",
            "actor": "agent:coder",
        },
    )
    code = main(
        ["--root", str(tmp_path / "ws"), "watch", "--task", "task:suspension"]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "implement user suspension" in text
    assert "VERIFIED" in text or "✓" in text
    assert "api tokens denied" in text
    assert "✕" in text or "FAILED" in text


def test_watch_changes_shows_relation(tmp_path: Path, capsys) -> None:
    ws, _ = _workspace(tmp_path)
    ingest_reported_event(
        ws.records,
        {
            "type": "artifact.changed",
            "path": "billing/invoices.py",
            "occurrence": "session:review-1",
            "actor": "agent:coder",
        },
    )
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "watch",
            "--session",
            "session:review-1",
            "--changes",
        ]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "UNEXPLAINED" in text
    assert "OUT OF SCOPE" not in text
