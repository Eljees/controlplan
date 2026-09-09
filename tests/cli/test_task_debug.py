from __future__ import annotations

from pathlib import Path

from agentctl.cli import main
from agentctl.debug import format_task_debug
from agentctl.verify import verify_contract_file
from control_kernel.workspace import Workspace

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "contracts"


def test_task_debug_report_names_failed_required_behaviors() -> None:
    outcome = verify_contract_file(
        FIXTURES / "task-password-reset.yaml",
        FIXTURES / "evidence-fail.json",
    )
    report = format_task_debug(
        task=outcome["task"],
        agent="agent:coder",
        authority="PASS",
        changed=["auth/reset.py", "auth/session.py"],
        outcome=outcome,
    )
    assert report.startswith("TASK DEBUG")
    assert "existing sessions revoked" in report
    assert "BLOCK" in report
    assert "COMPLETE" in report
    assert "Probable divergence" in report
    assert "revoke_all" in report


def test_debug_cli_prints_task_report(tmp_path: Path, capsys) -> None:
    root = tmp_path / "control"
    code = main(
        [
            "--root",
            str(root),
            "debug",
            "task:password-reset-218",
            "--contract",
            str(FIXTURES / "task-password-reset.yaml"),
            "--evidence",
            str(FIXTURES / "evidence-fail.json"),
            "--agent",
            "agent:coder",
            "--changed",
            "auth/reset.py",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "TASK DEBUG" in captured.out
    assert "existing sessions revoked" in captured.out
    assert "Probable divergence" in captured.out


def test_records_include_pdf_candidate_tables(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    names = set(ws.records.table_names())
    for table in (
        "decisions",
        "findings",
        "evidence",
        "occurrences",
        "task_contracts",
        "requirements",
        "workflow_states",
        "runtime_state",
    ):
        assert table in names
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    ws.authorize(coder, "read_file", None, "session:occ-1")
    assert ws.records.list_authorizations()
