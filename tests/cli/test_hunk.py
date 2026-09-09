from __future__ import annotations

from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.hunk import annotate_path
from agentctl.intent import intent_for_path
from agentctl.task_lifecycle import sync_contract
from agentctl.verify import load_task_contract
from control_kernel.workspace import Workspace


def _workspace(tmp_path: Path) -> Workspace:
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
            "occurrence": "session:hunk-1",
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    return ws


def test_session_hunk_recommends_accept(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    intent = intent_for_path("src/auth/session.py", records=ws.records)
    note = annotate_path("src/auth/session.py", records=ws.records)
    assert note["apply"] == "cursor"
    assert note["action"] == "accept"
    assert note["relation"] in {"DIRECT", "DEPENDENCY"}
    assert intent.get("requirements")


def test_billing_hunk_recommends_reject(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    note = annotate_path("billing/invoices.py", records=ws.records)
    assert note["action"] == "reject"
    assert note["drift"]
    assert note["drift"]["reason"] == "outside_task"


def test_hunk_cli_prints_cursor_apply(tmp_path: Path, capsys) -> None:
    _workspace(tmp_path)
    code = main(
        ["--root", str(tmp_path / "ws"), "hunk", "--file", "billing/invoices.py"]
    )
    assert code == 0
    text = capsys.readouterr().out
    assert "TASK DRIFT" in text
    assert "Cursor Apply" in text
    assert "second diff viewer" in text


def test_hunk_does_not_authorize(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    annotate_path("billing/invoices.py", records=ws.records)
    with ws.records._tx() as conn:
        count = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    assert count == 0
