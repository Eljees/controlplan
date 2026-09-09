from agentctl.findings import attach, classify, grade_executable, statement


def test_executable_fail_is_high_e3() -> None:
    finding = attach(
        {"expected": "prior sessions revoked", "result": "FAIL"},
        ok=False,
        grade=grade_executable(ok=False),
    )
    assert finding["evidence_grade"] == "E3"
    assert finding["classification"] == "broken"
    assert finding["ladder"] == "VERIFIED"
    assert finding["severity"] == "high"
    assert finding["statement"] == "Verification failed: prior sessions revoked"


def test_missing_method_is_unknown_not_fail() -> None:
    finding = attach(
        {"expected": "admin surface denies anonymous", "result": "UNKNOWN"},
        ok=None,
        grade=grade_executable(ok=None),
        missing=True,
    )
    assert finding["result"] == "UNKNOWN"
    assert finding["classification"] == "missing"
    assert finding["evidence_grade"] == "E0"
    assert finding["severity"] == "info"
    assert finding["statement"].startswith("Potential gap:")


def test_static_e2_fail_is_not_high() -> None:
    finding = attach(
        {"expected": "route is behind authentication", "result": "FAIL"},
        ok=False,
        grade="E2",
    )
    assert classify(ok=False) == "broken"
    assert finding["severity"] == "medium"
    assert "Observed implementation does not" in statement(
        "route is behind authentication", ok=False, grade="E2"
    )
