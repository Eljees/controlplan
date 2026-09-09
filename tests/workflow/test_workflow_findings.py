from __future__ import annotations

import json
from pathlib import Path

from agentctl.cli import main
from agentctl.collect import load_app
from agentctl.provenance import introduced_by
from agentctl.workflow import list_packs, run_auth_lifecycle, run_workflow
from control_kernel.workspace import Workspace

APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"


class CompleteAuthApp:
    """Minimal duck-typed app that satisfies the full auth-lifecycle pack."""

    def __init__(self) -> None:
        self.users: dict[str, dict] = {}
        self.sessions: dict[str, str] = {}
        self.tokens: dict[str, str] = {}
        self.token_created: dict[str, int] = {}
        self.inbox: list = []
        self.clock_minutes = 0

    def signup(self, email: str, password: str, *, org_id: str = "org-a") -> None:
        self.users[email] = {
            "password": password,
            "verified": False,
            "suspended": False,
            "org_id": org_id,
        }

    def list_records(self, org_id: str) -> list[dict]:
        return [
            {"email": email, "org_id": user["org_id"]}
            for email, user in self.users.items()
            if user["org_id"] == org_id
        ]

    def email_verified(self, email: str) -> bool:
        return bool(self.users[email]["verified"])

    def verify_email(self, email: str, code: str) -> None:
        del code
        self.users[email]["verified"] = True

    def login(self, email: str, password: str) -> str:
        user = self.users[email]
        if not user["verified"] or user["suspended"] or user["password"] != password:
            raise RuntimeError("login denied")
        sid = f"sess-{email}-{len(self.sessions)}"
        self.sessions[sid] = email
        return sid

    def session_valid(self, sid: str) -> bool:
        email = self.sessions.get(sid)
        if not email:
            return False
        user = self.users.get(email)
        return bool(user) and not user["suspended"]

    def logout(self, sid: str) -> None:
        self.sessions.pop(sid, None)

    def request_reset(self, email: str) -> str:
        token = f"reset-{email}"
        self.tokens[token] = email
        self.token_created[token] = self.clock_minutes
        self.inbox.append((email, token))
        return token

    def advance_minutes(self, minutes: int) -> None:
        self.clock_minutes += minutes

    def apply_reset(self, token: str, new_password: str) -> None:
        created = self.token_created.get(token)
        if token not in self.tokens or created is None:
            raise RuntimeError("invalid token")
        if self.clock_minutes - created > 30:
            raise RuntimeError("expired")
        email = self.tokens.pop(token)
        self.token_created.pop(token, None)
        self.users[email]["password"] = new_password
        for sid, owner in list(self.sessions.items()):
            if owner == email:
                self.sessions.pop(sid, None)

    def suspend(self, email: str) -> None:
        self.users[email]["suspended"] = True
        for sid, owner in list(self.sessions.items()):
            if owner == email:
                self.sessions.pop(sid, None)

    def reactivate(self, email: str) -> None:
        self.users[email]["suspended"] = False

    def delete_user(self, email: str) -> None:
        self.users.pop(email, None)
        for sid, owner in list(self.sessions.items()):
            if owner == email:
                self.sessions.pop(sid, None)


def _by_workflow(findings: list[dict]) -> dict[str, dict]:
    return {item["workflow"]: item for item in findings}


def test_vibe_app_emits_expected_observed_findings() -> None:
    result = run_auth_lifecycle(load_app(APP))
    findings = _by_workflow(result["findings"])
    assert findings["suspension"]["expected"] == "existing sessions become invalid"
    assert findings["suspension"]["result"] == "PASS"
    assert findings["password-reset"]["result"] == "FAIL"
    assert "session" in findings["password-reset"]["observed"].lower()
    assert findings["logout"]["result"] == "UNKNOWN"
    assert findings["reactivation"]["result"] == "UNKNOWN"
    assert findings["deletion"]["result"] == "UNKNOWN"
    assert result["result"] == "FAIL"
    assert result["states"][-1] == "delete"


def test_complete_app_pack_passes() -> None:
    result = run_workflow("auth-lifecycle", CompleteAuthApp())
    assert result["result"] == "PASS"
    assert {item["result"] for item in result["findings"]} == {"PASS"}
    assert "logout" in result["states"]
    assert "reactivate" in result["states"]
    assert "delete" in result["states"]


def test_tenant_isolation_fails_on_vibe_app() -> None:
    result = run_workflow("tenant-isolation", load_app(APP))
    findings = _by_workflow(result["findings"])
    assert findings["listing"]["result"] == "PASS"
    assert findings["isolation"]["result"] == "FAIL"
    assert result["result"] == "FAIL"


def test_tenant_isolation_passes_on_complete_app() -> None:
    result = run_workflow("tenant-isolation", CompleteAuthApp())
    assert result["result"] == "PASS"
    assert {item["result"] for item in result["findings"]} == {"PASS"}


def test_privilege_boundary_fails_on_vibe_app() -> None:
    result = run_workflow("privilege-boundary", load_app(APP))
    findings = _by_workflow(result["findings"])
    assert findings["admin-surface"]["result"] == "FAIL"
    assert result["result"] == "FAIL"


class SecureAdminApp(CompleteAuthApp):
    def admin_dashboard(self) -> dict:
        raise PermissionError("admin only")


def test_privilege_boundary_passes_when_admin_denied() -> None:
    result = run_workflow("privilege-boundary", SecureAdminApp())
    assert result["result"] == "PASS"


def test_privilege_unknown_when_admin_absent() -> None:
    result = run_workflow("privilege-boundary", CompleteAuthApp())
    findings = _by_workflow(result["findings"])
    assert findings["admin-surface"]["result"] == "UNKNOWN"
    assert findings["admin-surface"]["evidence_grade"] == "E0"
    assert findings["admin-surface"]["classification"] == "missing"
    assert findings["admin-surface"]["ladder"] == "DISCOVERED"
    assert result["result"] == "PARTIAL"


def test_registered_packs_and_unknown_still_fail_closed() -> None:
    assert set(list_packs()) == {
        "auth-lifecycle",
        "tenant-isolation",
        "privilege-boundary",
        "password-reset",
        "session-lifecycle",
    }
    try:
        run_workflow("billing-lifecycle", CompleteAuthApp())
        raise AssertionError("unknown workflow must fail closed")
    except KeyError:
        pass


def test_password_reset_pack_fails_on_vibe_app() -> None:
    result = run_workflow("password-reset", load_app(APP))
    findings = _by_workflow(result["findings"])
    assert findings["token-single-use"]["result"] == "FAIL"
    assert findings["token-expiry"]["result"] == "FAIL"
    assert findings["reset-session-revoke"]["result"] == "FAIL"
    failed = findings["reset-session-revoke"]
    assert failed["evidence_grade"] == "E3"
    assert failed["classification"] == "broken"
    assert failed["ladder"] == "VERIFIED"
    assert failed["statement"].startswith("Verification failed:")
    assert failed["severity"] == "high"
    assert result["result"] == "FAIL"


def test_password_reset_pack_passes_on_complete_app() -> None:
    result = run_workflow("password-reset", CompleteAuthApp())
    assert result["result"] == "PASS"
    assert {item["result"] for item in result["findings"]} == {"PASS"}


def test_session_lifecycle_fails_on_vibe_app() -> None:
    result = run_workflow("session-lifecycle", load_app(APP))
    findings = _by_workflow(result["findings"])
    assert findings["session-verified"]["result"] == "PASS"
    assert findings["session-login"]["result"] == "PASS"
    assert findings["session-revoke"]["result"] == "FAIL"
    assert result["result"] == "FAIL"


def test_session_lifecycle_passes_on_complete_app() -> None:
    result = run_workflow("session-lifecycle", CompleteAuthApp())
    assert result["result"] == "PASS"


def test_cli_tenant_workflow(tmp_path: Path, capsys) -> None:
    assert (
        main(
            [
                "--root",
                str(tmp_path / "ws"),
                "workflow",
                "--name",
                "tenant-isolation",
                "--app",
                str(APP),
            ]
        )
        == 1
    )
    out = json.loads(capsys.readouterr().out)
    assert out["workflow"] == "tenant-isolation"
    assert any(item["workflow"] == "isolation" and item["result"] == "FAIL" for item in out["findings"])


def test_cli_workflow_prints_findings(tmp_path: Path, capsys) -> None:
    assert main(["--root", str(tmp_path / "ws"), "workflow", "--app", str(APP)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["workflow"] == "auth-lifecycle"
    assert any(item["workflow"] == "suspension" and item["result"] == "PASS" for item in out["findings"])
    assert any(item["workflow"] == "password-reset" and item["result"] == "FAIL" for item in out["findings"])


def test_failed_finding_joins_to_agent(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    result = run_auth_lifecycle(
        load_app(APP),
        ws.records,
        actor="agent:coder",
        task="task:password-reset-218",
        occurrence="session:wf-1",
    )
    failed = next(item for item in result["findings"] if item["result"] == "FAIL")
    blame = introduced_by(ws.records, failed["id"])
    assert blame["agent"] == "agent:coder"
    assert blame["task"] == "task:password-reset-218"
    assert blame["finding"] == failed["id"]
    assert blame["occurrence"] == "session:wf-1"


def test_cli_blame_finding(tmp_path: Path, capsys) -> None:
    root = tmp_path / "ws"
    assert main(["--root", str(root), "workflow", "--app", str(APP), "--actor", "agent:coder"]) == 1
    payload = json.loads(capsys.readouterr().out)
    finding_id = next(item["id"] for item in payload["findings"] if item["result"] == "FAIL")
    assert main(["--root", str(root), "blame", "--finding", finding_id]) == 0
    blame = json.loads(capsys.readouterr().out)
    assert blame["agent"] == "agent:coder"
    assert blame["finding"] == finding_id
