from __future__ import annotations

from pathlib import Path

from agentctl.cli import main
from agentctl.reconcile import reconcile_agent_contract
from control_kernel.workspace import Workspace

CONTRACT = Path(__file__).resolve().parents[2] / "contracts" / "agent.yaml"
APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"


def test_demo_makes_customer_read_live_for_agent_contract(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    ws = Workspace(root)
    report = reconcile_agent_contract(ws, CONTRACT)
    assert "capability:customer.read" in report["live"]
    assert "capability:customer.read" not in report["missing_live"]
    assert "capability:files" in report["extra_live"]
    assert report["drift"] is True


def test_reconcile_detects_undeclared_live_grant(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("billing", serves=owner)
    cap = ws.entities.register_capability("shell", tools=["bash"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    report = reconcile_agent_contract(ws, CONTRACT)
    assert report["drift"] is True
    assert "capability:shell" in report["extra_live"]
    assert "capability:customer.read" in report["missing_live"]


def test_audit_application_contract_surfaces(tmp_path: Path, capsys) -> None:
    contract = tmp_path / "application.yaml"
    contract.write_text(f"surfaces:\n  - \"{APP}\"\n", encoding="utf-8")
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "audit",
            "--application",
            str(contract),
            "--format",
            "json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "unguarded-endpoint" in captured.out
    assert "password-reset-incomplete" in captured.out


def test_application_reconcile_persists_rdf_graph(tmp_path: Path, capsys) -> None:
    root = tmp_path / "ws"
    contract = Path(__file__).resolve().parents[2] / "contracts" / "application.yaml"
    code = main(
        [
            "--root",
            str(root),
            "reconcile",
            str(contract),
            "--app",
            str(APP),
        ]
    )
    captured = capsys.readouterr()
    ttl = root / "application-graph.ttl"
    assert ttl.is_file()
    text = ttl.read_text(encoding="utf-8")
    assert "ApplicationGraph" in text
    assert "app:Workflow" in text or "workflow_" in text
    assert "graph_ttl_path" in captured.out
    del code
