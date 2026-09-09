from __future__ import annotations

from pathlib import Path

from agentctl.appgraph import extract_application_graph, reconcile_application_contract
from agentctl.cli import main
from agentctl.debug import probable_divergence
from agentctl.incremental import plan_incremental
from control_kernel.workspace import Workspace

APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"
CONTRACT = Path(__file__).resolve().parents[1] / "fixtures" / "contracts" / "task-password-reset.yaml"
APP_CONTRACT = Path(__file__).resolve().parents[2] / "contracts" / "application.yaml"


def test_incremental_plan_fans_out_file_to_requirements() -> None:
    plan = plan_incremental(["auth/reset.py"], contract_path=CONTRACT)
    assert "password-reset:reset" in plan["components"]
    assert "password-reset" in plan["workflows"]
    assert "existing sessions revoked" in plan["requirements"]
    assert "existing sessions revoked" in plan["critical"]


def test_application_graph_reconciles_against_contract() -> None:
    graph = extract_application_graph(APP)
    assert "password-reset" in graph["workflows"]
    assert graph["constraints"]["tenant_isolation"] == "absent"
    assert graph["constraints"]["session_revoke_on_reset"] == "absent"
    report = reconcile_application_contract(APP_CONTRACT, APP)
    assert report["drift"] is True
    assert "tenant_isolation" in report["constraint_drift"]
    assert "session_revoke_on_reset" in report["constraint_drift"]


def test_probable_divergence_names_missing_revoke() -> None:
    hints = probable_divergence(
        ["existing sessions revoked"],
        [{"category": "unguarded-endpoint"}],
    )
    assert any("revoke_all" in item for item in hints)
    assert any("Depends" in item for item in hints)


def test_replay_reuses_stored_evidence(tmp_path: Path, capsys) -> None:
    root = tmp_path / "ws"
    first = main(
        [
            "--root",
            str(root),
            "verify",
            "--contract",
            str(CONTRACT),
            "--app",
            str(APP),
        ]
    )
    assert first == 1
    capsys.readouterr()
    code = main(
        [
            "--root",
            str(root),
            "test",
            "--contract",
            str(CONTRACT),
            "--replay",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "replayed" in captured.out
    assert "existing sessions revoked" in captured.out
    ws = Workspace(root)
    assert ws.records.get_runtime("last_verify")
    assert any(name == "evidence" for name in ws.records.table_names())
