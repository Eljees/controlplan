from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from agentctl.cli import main
from agentctl.task_lifecycle import (
    FILE_STATUSES,
    STATUSES,
    TaskLifecycleError,
    activate,
    begin_verify,
    claim_complete,
    finish_verify,
    material_fingerprint,
    sync_contract,
    transition,
)
from agentctl.verify import load_task_contract, verify_task
from control_kernel.workspace import Workspace

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "contracts"


def _write_contract(path: Path, **spec_over: object) -> Path:
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": "task:lifecycle-demo"},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "prove lifecycle",
            "required": ["closed default denies every tool"],
            "optional": [],
            "forbidden": ["authorize exception allows"],
            "required_evidence": ["pytest"],
            "occurrence": "session:task-1",
            "baseline": "no auth reset yet",
            "constraints": {"critical_not_averaged": True},
        },
    }
    spec = doc["spec"]
    spec.update(spec_over)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def test_existing_yaml_defaults_to_active_version_one() -> None:
    contract = load_task_contract(FIXTURES / "task-password-reset.yaml")
    assert contract["id"] == "task:password-reset-218"
    assert contract["version"] == 1
    assert contract["status"] == "active"
    assert contract["objective"]
    assert contract["assigned_agent"] == "agent:coder"
    assert contract["baseline"] is None
    assert contract["constraints"] == {}
    assert contract["occurrence"] is None


def test_file_may_only_declare_draft_or_active(tmp_path: Path) -> None:
    path = _write_contract(tmp_path / "task.yaml")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    raw["spec"]["status"] = "passed"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(TaskLifecycleError, match="file status"):
        load_task_contract(path)
    assert "passed" not in FILE_STATUSES
    assert STATUSES >= FILE_STATUSES


def test_illegal_transitions_denied() -> None:
    with pytest.raises(TaskLifecycleError):
        transition("draft", "passed")
    with pytest.raises(TaskLifecycleError):
        transition("verifying", "draft")
    with pytest.raises(TaskLifecycleError):
        transition("active", "passed")
    assert transition("draft", "active") == "active"
    assert transition("active", "verifying") == "verifying"
    assert transition("verifying", "failed") == "failed"
    assert transition("agent_claimed_complete", "verifying") == "verifying"


def test_material_change_bumps_version_and_marks_changed(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(tmp_path / "task.yaml")
    first = sync_contract(ws.records, load_task_contract(path), path.read_text(encoding="utf-8"))
    assert first["version"] == 1
    assert first["status"] == "active"
    assert first["occurrence"] == "session:task-1"

    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    raw["spec"]["required"].append("token single-use")
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    second = sync_contract(ws.records, load_task_contract(path), path.read_text(encoding="utf-8"))
    assert second["version"] == 2
    assert second["status"] == "changed"
    assert second["id"] == first["id"]
    assert material_fingerprint(load_task_contract(path)) != first["fingerprint"]


def test_identical_body_does_not_bump_version(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(tmp_path / "task.yaml")
    body = path.read_text(encoding="utf-8")
    first = sync_contract(ws.records, load_task_contract(path), body)
    again = sync_contract(ws.records, load_task_contract(path), body)
    assert again["version"] == first["version"] == 1
    assert again["status"] == "active"


def test_draft_edit_stays_draft_and_still_versions(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(tmp_path / "task.yaml", status="draft")
    first = sync_contract(ws.records, load_task_contract(path), path.read_text(encoding="utf-8"))
    assert first["status"] == "draft"
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    raw["spec"]["objective"] = "prove versioning while drafting"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    second = sync_contract(ws.records, load_task_contract(path), path.read_text(encoding="utf-8"))
    assert second["version"] == 2
    assert second["status"] == "draft"


def test_activate_then_claim_is_not_a_pass(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(tmp_path / "task.yaml", status="draft")
    sync_contract(ws.records, load_task_contract(path), path.read_text(encoding="utf-8"))
    row = activate(ws.records, "task:lifecycle-demo")
    assert row["status"] == "active"
    claimed = claim_complete(ws.records, ws.claims, "task:lifecycle-demo", actor="agent:coder")
    assert claimed["status"] == "agent_claimed_complete"
    claims = [c for c in ws.claims._graph.claims.values() if "task:lifecycle-demo" in c.about]
    assert claims
    assert claims[0].method == "proposed"
    assert claims[0].asserted_by == "agent:coder"
    outcome = verify_task(
        ["closed default denies every tool"],
        {"closed default denies every tool": False},
        forbidden=["authorize exception allows"],
    )
    assert outcome["result"] == "FAIL"


def test_verify_maps_result_and_ignores_agent_claim(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(tmp_path / "task.yaml")
    sync_contract(ws.records, load_task_contract(path), path.read_text(encoding="utf-8"))
    claim_complete(ws.records, ws.claims, "task:lifecycle-demo", actor="agent:coder")
    begin_verify(ws.records, "task:lifecycle-demo")
    row = finish_verify(ws.records, "task:lifecycle-demo", "FAIL")
    assert row["status"] == "failed"
    assert row["claimed"] is True


def test_cannot_finish_verify_from_active_without_begin(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    path = _write_contract(tmp_path / "task.yaml")
    sync_contract(ws.records, load_task_contract(path), path.read_text(encoding="utf-8"))
    with pytest.raises(TaskLifecycleError):
        finish_verify(ws.records, "task:lifecycle-demo", "PASS")


def test_cli_task_status_activate_claim_and_verify(tmp_path: Path, capsys) -> None:
    root = tmp_path / "ws"
    path = _write_contract(tmp_path / "task.yaml", status="draft")
    evidence = tmp_path / "evidence.json"
    evidence.write_text(
        json.dumps({"closed default denies every tool": True, "authorize exception allows": False}),
        encoding="utf-8",
    )
    assert main(["--root", str(root), "init"]) == 0
    capsys.readouterr()
    assert main(["--root", str(root), "task", "status", "--contract", str(path)]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["status"] == "draft"
    assert status["version"] == 1
    assert main(["--root", str(root), "task", "activate", "--contract", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "active"
    assert (
        main(
            [
                "--root",
                str(root),
                "task",
                "claim",
                "--contract",
                str(path),
                "--actor",
                "agent:coder",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["status"] == "agent_claimed_complete"
    code = main(
        [
            "--root",
            str(root),
            "verify",
            "--contract",
            str(path),
            "--evidence",
            str(evidence),
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert code == 0
    assert out["result"] == "PASS"
    assert out["status"] == "passed"
    assert out["version"] == 1
    assert out["claimed"] is True
    assert out["agent_claimed"] == "COMPLETE"
