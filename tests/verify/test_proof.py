from __future__ import annotations

import json
from pathlib import Path

import yaml

from agentctl.cli import main
from agentctl.proof import build_proof, render_proof, render_send_back
from agentctl.task_lifecycle import claim_complete, sync_contract
from agentctl.verify import load_task_contract
from control_kernel.events import ingest_reported_event
from control_kernel.workspace import Workspace


def _write_contract(path: Path, *, required: list[str]) -> Path:
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": "task:suspension"},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "implement user suspension",
            "required": required,
            "forbidden": [],
            "occurrence": "session:suspend-1",
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _partial_workspace(tmp_path: Path) -> tuple[Workspace, Path]:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(
        tmp_path / "task.yaml",
        required=["suspension persisted", "existing sessions denied", "api tokens denied"],
    )
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    claim_complete(ws.records, ws.claims, contract["id"], actor="agent:coder")
    evidence = tmp_path / "evidence.json"
    evidence.write_text(
        json.dumps(
            {
                "suspension persisted": True,
                "existing sessions denied": True,
                "api tokens denied": False,
            }
        ),
        encoding="utf-8",
    )
    ingest_reported_event(
        ws.records,
        {
            "type": "artifact.changed",
            "path": "src/auth/session.py",
            "occurrence": "session:suspend-1",
            "actor": "agent:coder",
        },
    )
    ingest_reported_event(
        ws.records,
        {
            "type": "test.completed",
            "name": "test_api_token_after_suspend",
            "exit_code": 1,
            "occurrence": "session:suspend-1",
            "actor": "agent:coder",
        },
    )
    assert (
        main(
            [
                "--root",
                str(tmp_path / "ws"),
                "verify",
                "--contract",
                str(path),
                "--evidence",
                str(evidence),
            ]
        )
        == 1
    )
    return ws, path


def test_claimed_partial_proof_is_do_not_merge(tmp_path: Path, capsys) -> None:
    ws, path = _partial_workspace(tmp_path)
    capsys.readouterr()
    contract = load_task_contract(path)
    bundle = build_proof(ws, contract)
    assert bundle["agent_claim"] == "COMPLETE"
    assert bundle["verified_result"] == "PARTIAL"
    assert bundle["recommendation"] == "DO NOT MERGE"
    assert bundle["requirements"]["failed"] == ["api tokens denied"]
    assert "suspension persisted" in bundle["requirements"]["passing"]
    assert "src/auth/session.py" in bundle["code"]["files"]
    assert bundle["tests"]["failed"] >= 1
    text = render_proof(bundle)
    assert "TASK COMPLETION REPORT" in text
    assert "DO NOT MERGE" in text
    assert "PARTIAL" in text
    assert "COMPLETE" in text


def test_send_back_names_failed_requirement_and_protects_passing(tmp_path: Path, capsys) -> None:
    ws, path = _partial_workspace(tmp_path)
    capsys.readouterr()
    bundle = build_proof(ws, load_task_contract(path))
    prompt = render_send_back(bundle)
    assert "FIX REMAINING" in prompt
    assert "api tokens denied" in prompt
    assert "Do not modify already passing requirements" in prompt
    assert "suspension persisted" in prompt
    assert "Verify before claiming completion" in prompt
    assert "COMPLETE" not in prompt or "do not claim" in prompt.lower() or "Verify before" in prompt


def test_pass_recommends_merge_and_has_nothing_remaining(tmp_path: Path, capsys) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(tmp_path / "task.yaml", required=["suspension persisted"])
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    claim_complete(ws.records, ws.claims, contract["id"], actor="agent:coder")
    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps({"suspension persisted": True}), encoding="utf-8")
    assert (
        main(
            [
                "--root",
                str(tmp_path / "ws"),
                "verify",
                "--contract",
                str(path),
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    capsys.readouterr()
    bundle = build_proof(ws, load_task_contract(path))
    assert bundle["verified_result"] == "PASS"
    assert bundle["recommendation"] == "MERGE"
    assert render_send_back(bundle).startswith("No remaining requirements")


def test_cli_proof_and_remaining(tmp_path: Path, capsys) -> None:
    _partial_workspace(tmp_path)
    capsys.readouterr()
    path = tmp_path / "task.yaml"
    code = main(["--root", str(tmp_path / "ws"), "task", "proof", "--contract", str(path)])
    out = capsys.readouterr().out
    assert code == 1
    assert "TASK COMPLETION REPORT" in out
    assert "DO NOT MERGE" in out
    code = main(["--root", str(tmp_path / "ws"), "task", "remaining", "--contract", str(path)])
    prompt = capsys.readouterr().out
    assert code == 1
    assert "FIX REMAINING" in prompt
    assert "api tokens denied" in prompt
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "task",
            "proof",
            "--contract",
            str(path),
            "--format",
            "json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["recommendation"] == "DO NOT MERGE"
    assert code == 1
