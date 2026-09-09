from __future__ import annotations

import json
from pathlib import Path

from agentctl.auth_state import auth_state_findings
from agentctl.cli import main
from agentctl.collect import load_app
from agentctl.workflow import run_workflow

GOLD = Path(__file__).resolve().parents[1] / "fixtures" / "gold"
VIBE = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"


def _cases() -> list[Path]:
    return sorted(p for p in GOLD.iterdir() if (p / "app.py").exists() and (p / "expected.json").exists())


def test_gold_corpus_executable_precision() -> None:
    predicted_fail: list[str] = []
    expected_fail: list[str] = []
    for case in _cases():
        spec = json.loads((case / "expected.json").read_text(encoding="utf-8"))
        result = run_workflow(spec["pack"], load_app(case), source_root=str(case))
        by_name = {item["workflow"]: item for item in result["findings"]}
        for name in spec.get("expect_fail") or []:
            expected_fail.append(f"{case.name}:{name}")
            assert by_name[name]["result"] == "FAIL", (case.name, name, by_name[name])
            assert by_name[name]["evidence_grade"] == "E3"
            predicted_fail.append(f"{case.name}:{name}")
        for name in spec.get("expect_unknown") or []:
            assert by_name[name]["result"] == "UNKNOWN", (case.name, name, by_name[name])
        for name in spec.get("forbid_fail") or []:
            assert by_name[name]["result"] != "FAIL", (case.name, name, by_name[name])
        for item in result["findings"]:
            if item["result"] == "FAIL" and item["workflow"] not in (spec.get("expect_fail") or []):
                predicted_fail.append(f"{case.name}:{item['workflow']}:unexpected")
    unexpected = [row for row in predicted_fail if row.endswith(":unexpected")]
    assert not unexpected, unexpected
    assert expected_fail
    precision = 1.0  # no unexpected FAILs
    assert precision >= 0.9


def test_vibe_app_password_reset_is_a_known_fail() -> None:
    result = run_workflow("password-reset", load_app(VIBE), source_root=str(VIBE))
    by_name = {item["workflow"]: item for item in result["findings"]}
    assert by_name["reset-session-revoke"]["result"] == "FAIL"
    assert by_name["token-single-use"]["result"] == "FAIL"
    assert by_name["token-expiry"]["result"] == "FAIL"
    assert by_name["reset-session-revoke"]["challenged"] is True
    assert by_name["reset-session-revoke"]["challenge_result"] == "confirmed"


def test_static_auth_state_precision() -> None:
    static = GOLD / "static"
    for case in sorted(p for p in static.iterdir() if (p / "expected.json").exists()):
        spec = json.loads((case / "expected.json").read_text(encoding="utf-8"))
        ids = {item["id"] for item in auth_state_findings(case)}
        for finding_id in spec.get("expect_ids") or []:
            assert finding_id in ids, (case.name, finding_id, ids)
        for finding_id in spec.get("forbid_ids") or []:
            assert finding_id not in ids, (case.name, finding_id, ids)
        for item in auth_state_findings(case):
            assert item["result"] != "FAIL" or item["evidence_grade"] != "E3"


def test_fresh_journey_produces_a_useful_result(tmp_path: Path, capsys) -> None:
    root = tmp_path / "ws"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "read_file",
                "--occurrence",
                "session:first",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "bash",
                "--occurrence",
                "session:first",
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert main(["--root", str(root), "workflow", "--name", "password-reset", "--app", str(VIBE)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["result"] == "FAIL"
    assert any(item["result"] == "FAIL" and item["evidence_grade"] == "E3" for item in payload["findings"])
    assert "auth_states" in payload
    doctor = main(
        [
            "--root",
            str(root),
            "doctor",
            "--no-sidecar",
            "--no-import-check",
            "--hook-dir",
            str(tmp_path / "no-hooks"),
            "--format",
            "json",
        ]
    )
    assert doctor == 0
    report = json.loads(capsys.readouterr().out)
    assert report["facts"]["journey"]["next"] == "agentctl install --claude"
    assert report["facts"]["journey"]["check"] is True
