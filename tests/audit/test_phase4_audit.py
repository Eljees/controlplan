from __future__ import annotations

from pathlib import Path

from agentctl.audit import audit_tree, to_sarif

APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"


def test_audit_catches_auth_reset_session_and_tenant_gaps() -> None:
    findings = audit_tree(APP)
    categories = {item["category"] for item in findings}
    assert "authentication-absent" in categories
    assert "unguarded-endpoint" in categories
    assert "password-reset-incomplete" in categories
    assert "suspension-not-enforced" in categories
    assert "tenant-scoping-absent" in categories
    assert "missing-workflow-tests" in categories
    assert all(item["epistemic"] == "OBSERVED" for item in findings)


def test_sarif_is_well_formed() -> None:
    sarif = to_sarif(audit_tree(APP))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]
