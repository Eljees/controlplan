from __future__ import annotations

from pathlib import Path

from agentctl.verify import verify_contract_file, verify_task

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "contracts"


def test_all_required_evidence_passes() -> None:
    outcome = verify_contract_file(
        FIXTURES / "task-password-reset.yaml",
        FIXTURES / "evidence-pass.json",
    )
    assert outcome["result"] == "PASS"
    assert outcome["task"] == "task:password-reset-218"


def test_critical_session_revoke_is_not_averaged() -> None:
    outcome = verify_contract_file(
        FIXTURES / "task-password-reset.yaml",
        FIXTURES / "evidence-fail.json",
    )
    assert outcome["result"] == "FAIL"
    assert "existing sessions revoked" in outcome["failed"]


def test_missing_evidence_is_unknown_or_partial() -> None:
    outcome = verify_task(["reset request exists", "token single-use"], {})
    assert outcome["result"] == "UNKNOWN"
    outcome = verify_task(
        ["reset request exists", "token single-use"],
        {"reset request exists": True},
    )
    assert outcome["result"] == "PARTIAL"


def test_forbidden_observation_fails() -> None:
    outcome = verify_task(
        ["reset request exists"],
        {"reset request exists": True, "expose reset tokens": True},
        forbidden=["expose reset tokens"],
    )
    assert outcome["result"] == "FAIL"
