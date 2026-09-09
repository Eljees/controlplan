from __future__ import annotations

import json
from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.rates import completion_report, scoreboard
from agentctl.task_lifecycle import apply_verify, claim_complete, sync_contract
from agentctl.verify import load_task_contract
from control_kernel.workspace import Workspace

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "contracts"


def _write_task(path: Path, task_id: str, required: list[str]) -> Path:
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": task_id},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "rate fixture",
            "required": required,
            "forbidden": [],
            "status": "active",
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def test_false_completion_when_claim_is_not_passed(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_task(tmp_path / "task.yaml", "task:rates-a", ["closed default denies every tool"])
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    claim_complete(ws.records, ws.claims, "task:rates-a", actor="agent:coder")
    apply_verify(ws.records, contract, path.read_text(encoding="utf-8"), "FAIL")
    report = completion_report(ws.records)
    assert report["tasks"] == 1
    assert report["verified_completion_rate"] == 0.0
    assert report["false_completion_rate"] == 1.0
    assert report["regression_rate"] == 0.0
    assert report["claimed"] == 1
    assert report["passed"] == 0


def test_regression_after_later_fail(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_task(tmp_path / "task.yaml", "task:rates-b", ["closed default denies every tool"])
    contract = load_task_contract(path)
    body = path.read_text(encoding="utf-8")
    apply_verify(ws.records, contract, body, "PASS")
    apply_verify(ws.records, contract, body, "FAIL")
    report = completion_report(ws.records)
    assert report["verified_completion_rate"] == 0.0
    assert report["regression_rate"] == 1.0
    assert report["regressed"] == ["task:rates-b"]


def test_cli_task_rates_after_verify(tmp_path: Path, capsys) -> None:
    root = tmp_path / "ws"
    evidence = tmp_path / "evidence.json"
    evidence.write_text(
        json.dumps(
            {
                "reset request exists": True,
                "reset email sent": True,
                "token expiry <= 30 minutes": True,
                "token single-use": True,
                "password can change": True,
                "old password fails": True,
                "existing sessions revoked": True,
                "expose reset tokens": False,
                "weaken authentication": False,
            }
        ),
        encoding="utf-8",
    )
    assert main(["--root", str(root), "init"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "--root",
                str(root),
                "verify",
                "--contract",
                str(FIXTURES / "task-password-reset.yaml"),
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["--root", str(root), "task", "rates"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] == 1
    assert report["verified_completion_rate"] == 1.0
    assert report["false_completion_rate"] == 0.0
    assert report["source"] == "task_outcomes"


def test_scoreboard_groups_rates_by_assigned_agent(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    coder_path = _write_task(tmp_path / "coder.yaml", "task:coder-1", ["closed default denies every tool"])
    billing_path = _write_task(tmp_path / "billing.yaml", "task:billing-1", ["closed default denies every tool"])
    coder_doc = yaml.safe_load(coder_path.read_text(encoding="utf-8"))
    coder_doc["spec"]["assigned_to"] = {"agent": "coder"}
    coder_path.write_text(yaml.safe_dump(coder_doc, sort_keys=False), encoding="utf-8")
    billing_doc = yaml.safe_load(billing_path.read_text(encoding="utf-8"))
    billing_doc["spec"]["assigned_to"] = {"agent": "billing"}
    billing_path.write_text(yaml.safe_dump(billing_doc, sort_keys=False), encoding="utf-8")
    coder = load_task_contract(coder_path)
    billing = load_task_contract(billing_path)
    apply_verify(ws.records, coder, coder_path.read_text(encoding="utf-8"), "PASS")
    apply_verify(ws.records, billing, billing_path.read_text(encoding="utf-8"), "FAIL")
    board = scoreboard(ws.records)
    by_agent = {item["agent"]: item for item in board["agents"]}
    assert by_agent["agent:coder"]["verified_completion_rate"] == 1.0
    assert by_agent["agent:coder"]["passed"] == 1
    assert by_agent["agent:billing"]["verified_completion_rate"] == 0.0
    assert by_agent["agent:billing"]["passed"] == 0
    assert board["overall"]["tasks"] == 2


def test_cli_task_scoreboard(tmp_path: Path, capsys) -> None:
    root = tmp_path / "ws"
    evidence = tmp_path / "evidence.json"
    evidence.write_text(
        json.dumps(
            {
                "reset request exists": True,
                "reset email sent": True,
                "token expiry <= 30 minutes": True,
                "token single-use": True,
                "password can change": True,
                "old password fails": True,
                "existing sessions revoked": True,
                "expose reset tokens": False,
                "weaken authentication": False,
            }
        ),
        encoding="utf-8",
    )
    assert main(["--root", str(root), "init"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "--root",
                str(root),
                "verify",
                "--contract",
                str(FIXTURES / "task-password-reset.yaml"),
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["--root", str(root), "task", "scoreboard"]) == 0
    board = json.loads(capsys.readouterr().out)
    assert board["agents"]
    assert board["overall"]["passed"] == 1
    assert any(item["agent"] == "agent:coder" for item in board["agents"])
