from __future__ import annotations

from pathlib import Path

from agentctl.cli import main
from agentctl.collect import collect_from_app

APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"
CONTRACT = Path(__file__).resolve().parents[1] / "fixtures" / "contracts" / "task-password-reset.yaml"


def test_collect_runs_the_app_not_a_json_file() -> None:
    outcome = collect_from_app(APP, contract_path=CONTRACT)
    evidence = outcome["evidence"]
    assert evidence["reset request exists"] is True
    assert evidence["reset email sent"] is True
    assert evidence["password can change"] is True
    assert evidence["old password fails"] is True
    assert evidence["token single-use"] is False
    assert evidence["token expiry <= 30 minutes"] is False
    assert evidence["existing sessions revoked"] is False
    assert outcome["result"] == "FAIL"
    assert "existing sessions revoked" in outcome["failed"]
    assert "workflow-probe" in outcome["collectors"]


def test_verify_cli_against_app(tmp_path: Path, capsys) -> None:
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "verify",
            "--contract",
            str(CONTRACT),
            "--app",
            str(APP),
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "existing sessions revoked" in captured.out
    assert "workflow-probe" in captured.out
