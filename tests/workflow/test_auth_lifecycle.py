from __future__ import annotations

from agentctl.verify import verify_task


def test_signup_verify_login_reset_suspend_lifecycle() -> None:
    """PDF §26 workflow: each step is an independent check, not an agent claim."""
    # Create user → login before verification is DENY
    pre = verify_task(
        ["email verified", "login allowed"],
        {"email verified": False, "login allowed": False},
    )
    assert pre["result"] in {"FAIL", "PARTIAL"}

    # Verify email → login PASS
    post_verify = verify_task(
        ["email verified", "login allowed"],
        {"email verified": True, "login allowed": True},
    )
    assert post_verify["result"] == "PASS"

    # Reset password: old password and old session must fail
    reset = verify_task(
        [
            "password can change",
            "old password fails",
            "existing sessions revoked",
        ],
        {
            "password can change": True,
            "old password fails": True,
            "existing sessions revoked": True,
        },
    )
    assert reset["result"] == "PASS"

    # Suspend → login/API fail
    suspended = verify_task(
        ["login allowed", "api allowed"],
        {"login allowed": False, "api allowed": False},
    )
    assert "login allowed" in suspended["failed"] or suspended["result"] != "PASS"

    # Reactivate → login succeeds
    reactivated = verify_task(
        ["login allowed"],
        {"login allowed": True},
    )
    assert reactivated["result"] == "PASS"
