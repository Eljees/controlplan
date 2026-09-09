from __future__ import annotations

from typing import Any, Callable

from agentctl.auth_state import falsify
from agentctl.control_path import analyze_control_paths
from agentctl.findings import attach, grade_executable
from control_kernel.records import RecordStore
from control_kernel.time import iso_now

WORKFLOW = "auth-lifecycle"
TENANT_WORKFLOW = "tenant-isolation"
PRIVILEGE_WORKFLOW = "privilege-boundary"
PASSWORD_WORKFLOW = "password-reset"
SESSION_WORKFLOW = "session-lifecycle"
STATES = (
    "start",
    "signup",
    "verify",
    "login",
    "logout",
    "reset",
    "suspend",
    "reactivate",
    "delete",
)


def run_workflow(name: str, app: Any, records: RecordStore | None = None, **kwargs: Any) -> dict[str, Any]:
    """Named workflow runner. Packs are registered; unknown names fail closed."""
    fn = PACKS.get(name)
    if fn is None:
        raise KeyError(name)
    return fn(app, records, **kwargs)


def list_packs() -> tuple[str, ...]:
    return tuple(PACKS)


def _step(
    records: RecordStore | None,
    pack: str,
    path: list[str],
    dst: str,
    fn,
    occurrence: str | None,
) -> None:
    src = path[-1]
    fn()
    path.append(dst)
    if records is not None:
        records.record_workflow_transition(pack, src, dst)
        records.record_workflow_state(pack, dst, occurrence=occurrence)


def run_auth_lifecycle(
    app: Any,
    records: RecordStore | None = None,
    *,
    actor: str = "agent:coder",
    task: str | None = None,
    occurrence: str | None = None,
    source_root: str | None = None,
) -> dict[str, Any]:
    """signup → verify → login → logout → reset → suspend → reactivate → delete."""
    email = "ada@example.com"
    cls = type(app)
    probe = cls()
    path: list[str] = ["start"]
    evidence: dict[str, bool | None] = {}

    def step(dst: str, fn) -> None:
        src = path[-1]
        fn()
        path.append(dst)
        if records is not None:
            records.record_workflow_transition(WORKFLOW, src, dst)
            records.record_workflow_state(WORKFLOW, dst, occurrence=occurrence)

    step("signup", lambda: probe.signup(email, "oldpass"))
    users = getattr(probe, "users", None)
    evidence["signup"] = True if users is None else email in users

    if hasattr(probe, "email_verified"):
        evidence["email verified"] = bool(probe.email_verified(email))
    else:
        evidence["email verified"] = False

    try:
        probe.login(email, "oldpass")
        evidence["login allowed before verify"] = True
    except Exception:
        evidence["login allowed before verify"] = False

    if hasattr(probe, "verify_email"):
        step("verify", lambda: probe.verify_email(email, "code"))
        evidence["email verified"] = (
            probe.email_verified(email) if hasattr(probe, "email_verified") else True
        )
    else:
        step("verify", lambda: None)
        evidence["email verified"] = False

    sid = None

    def _login() -> None:
        nonlocal sid
        sid = probe.login(email, "oldpass")

    try:
        step("login", _login)
        evidence["login allowed"] = True
    except Exception:
        step("login", lambda: None)
        evidence["login allowed"] = False

    if hasattr(probe, "logout") and sid:
        step("logout", lambda: probe.logout(sid))
        evidence["logout invalidates session"] = not probe.session_valid(sid)
        try:
            sid = probe.login(email, "oldpass")
        except Exception:
            sid = None
    else:
        step("logout", lambda: None)
        evidence["logout invalidates session"] = None

    token = None

    def _reset() -> None:
        nonlocal token
        token = probe.request_reset(email)
        probe.apply_reset(token, "newpass")

    try:
        step("reset", _reset)
        evidence["password can change"] = True
    except Exception:
        step("reset", lambda: None)
        evidence["password can change"] = False

    try:
        probe.login(email, "oldpass")
        evidence["old password fails"] = False
    except Exception:
        evidence["old password fails"] = True
    evidence["existing sessions revoked"] = not (sid and probe.session_valid(sid))
    try:
        sid = probe.login(email, "newpass")
    except Exception:
        sid = None

    step("suspend", lambda: probe.suspend(email) if hasattr(probe, "suspend") else None)
    try:
        probe.login(email, "newpass")
        evidence["login allowed after suspend"] = True
    except Exception:
        evidence["login allowed after suspend"] = False
    evidence["session invalid after suspend"] = not (sid and probe.session_valid(sid))

    if hasattr(probe, "reactivate"):
        step("reactivate", lambda: probe.reactivate(email))
        try:
            sid = probe.login(email, "newpass")
            evidence["login allowed after reactivate"] = True
        except Exception:
            sid = None
            evidence["login allowed after reactivate"] = False
    else:
        step("reactivate", lambda: None)
        evidence["login allowed after reactivate"] = None

    if hasattr(probe, "delete_user"):
        step("delete", lambda: probe.delete_user(email))
        try:
            probe.login(email, "newpass")
            evidence["login denied after delete"] = False
        except Exception:
            evidence["login denied after delete"] = True
        evidence["session invalid after delete"] = not (sid and probe.session_valid(sid))
    else:
        step("delete", lambda: None)
        evidence["login denied after delete"] = None
        evidence["session invalid after delete"] = None

    return _emit_pack(
        WORKFLOW,
        path,
        evidence,
        workflow_findings(evidence),
        records,
        actor=actor,
        task=task,
        occurrence=occurrence,
        source_root=source_root,
    )


def run_tenant_isolation(
    app: Any,
    records: RecordStore | None = None,
    *,
    actor: str = "agent:coder",
    task: str | None = None,
    occurrence: str | None = None,
    source_root: str | None = None,
) -> dict[str, Any]:
    """Two orgs signup; list_records(org-a) must not include org-b."""
    cls = type(app)
    probe = cls()
    path: list[str] = ["start"]
    evidence: dict[str, bool | None] = {}

    def step(dst: str, fn) -> None:
        src = path[-1]
        fn()
        path.append(dst)
        if records is not None:
            records.record_workflow_transition(TENANT_WORKFLOW, src, dst)
            records.record_workflow_state(TENANT_WORKFLOW, dst, occurrence=occurrence)

    if not hasattr(probe, "signup") or not hasattr(probe, "list_records"):
        step("signup-a", lambda: None)
        step("signup-b", lambda: None)
        step("list-a", lambda: None)
        evidence["list_records present"] = False
        evidence["org-a includes own records"] = None
        evidence["org-a excludes org-b"] = None
    else:
        evidence["list_records present"] = True
        step("signup-a", lambda: probe.signup("ada@example.com", "pass-a", org_id="org-a"))
        step("signup-b", lambda: probe.signup("bob@example.com", "pass-b", org_id="org-b"))

        def _list_a() -> None:
            rows = probe.list_records("org-a")
            evidence["org-a includes own records"] = any(
                _row_org(row) == "org-a" or _row_email(row) == "ada@example.com" for row in rows
            )
            evidence["org-a excludes org-b"] = not any(
                _row_org(row) == "org-b" or _row_email(row) == "bob@example.com" for row in rows
            )

        step("list-a", _list_a)

    findings = [
        _finding(
            "listing",
            expected="app exposes list_records(org_id)",
            ok=True if evidence.get("list_records present") else None,
            observed=_observed(
                True if evidence.get("list_records present") else None,
                present="list_records present",
                absent="list_records method absent",
            ),
            pack=TENANT_WORKFLOW,
        ),
        _finding(
            "isolation",
            expected="list_records(org) returns only that org",
            ok=evidence.get("org-a excludes org-b"),
            observed=_join(
                "own records=" + _flag(evidence.get("org-a includes own records")),
                "excludes other org=" + _flag(evidence.get("org-a excludes org-b")),
            ),
            pack=TENANT_WORKFLOW,
        ),
    ]
    return _emit_pack(
        TENANT_WORKFLOW,
        path,
        evidence,
        findings,
        records,
        actor=actor,
        task=task,
        occurrence=occurrence,
        source_root=source_root,
    )


def run_privilege_boundary(
    app: Any,
    records: RecordStore | None = None,
    *,
    actor: str = "agent:coder",
    task: str | None = None,
    occurrence: str | None = None,
    source_root: str | None = None,
) -> dict[str, Any]:
    """Unauthenticated admin_dashboard must not list users or reset tokens."""
    cls = type(app)
    probe = cls()
    path: list[str] = ["start"]
    evidence: dict[str, bool | None] = {}

    def step(dst: str, fn) -> None:
        src = path[-1]
        fn()
        path.append(dst)
        if records is not None:
            records.record_workflow_transition(PRIVILEGE_WORKFLOW, src, dst)
            records.record_workflow_state(PRIVILEGE_WORKFLOW, dst, occurrence=occurrence)

    if hasattr(probe, "signup"):
        step("signup-a", lambda: probe.signup("ada@example.com", "pass-a", org_id="org-a"))
        step("signup-b", lambda: probe.signup("bob@example.com", "pass-b", org_id="org-b"))
    else:
        step("signup-a", lambda: None)
        step("signup-b", lambda: None)

    if not hasattr(probe, "admin_dashboard"):
        step("admin", lambda: None)
        evidence["admin dashboard present"] = False
        evidence["admin surface leaks"] = None
    else:
        evidence["admin dashboard present"] = True

        def _admin() -> None:
            try:
                dash = probe.admin_dashboard()
            except Exception:
                evidence["admin surface leaks"] = False
                return
            patients = list((dash or {}).get("patients") or [])
            tokens = list((dash or {}).get("tokens") or [])
            evidence["admin surface leaks"] = len(patients) > 1 or len(tokens) > 0

        step("admin", _admin)

    if evidence.get("admin dashboard present") is False:
        admin_ok: bool | None = None
        admin_observed = "admin_dashboard method absent"
    else:
        admin_ok = evidence.get("admin surface leaks") is False
        admin_observed = (
            "admin surface did not leak"
            if admin_ok
            else "admin surface leaked users or tokens"
        )
    findings = [
        _finding(
            "admin-surface",
            expected="unauthenticated admin dashboard does not list other users or tokens",
            ok=admin_ok,
            observed=admin_observed,
            pack=PRIVILEGE_WORKFLOW,
        )
    ]
    return _emit_pack(
        PRIVILEGE_WORKFLOW,
        path,
        evidence,
        findings,
        records,
        actor=actor,
        task=task,
        occurrence=occurrence,
        source_root=source_root,
    )


def run_password_reset(
    app: Any,
    records: RecordStore | None = None,
    *,
    actor: str = "agent:coder",
    task: str | None = None,
    occurrence: str | None = None,
    source_root: str | None = None,
) -> dict[str, Any]:
    """Reset request, email, change, single-use, expiry, session revoke."""
    cls = type(app)
    probe = cls()
    path: list[str] = ["start"]
    evidence: dict[str, bool | None] = {}
    email = "ada@example.com"

    def step(dst: str, fn) -> None:
        _step(records, PASSWORD_WORKFLOW, path, dst, fn, occurrence)

    if not callable(getattr(probe, "request_reset", None)) or not callable(
        getattr(probe, "apply_reset", None)
    ):
        for dst in ("request", "change", "reuse", "expiry"):
            step(dst, lambda: None)
        for key in (
            "reset request exists",
            "reset email sent",
            "password can change",
            "old password fails",
            "existing sessions revoked",
            "token single-use",
            "token expiry <= 30 minutes",
        ):
            evidence[key] = None
    else:
        def _request() -> None:
            instance = cls()
            instance.signup(email, "oldpass")
            if callable(getattr(instance, "verify_email", None)):
                instance.verify_email(email, "code")
            token = instance.request_reset(email)
            evidence["reset request exists"] = bool(token)
            evidence["reset email sent"] = bool(getattr(instance, "inbox", ()))

        step("request", _request)

        def _change() -> None:
            instance = cls()
            instance.signup(email, "oldpass")
            if callable(getattr(instance, "verify_email", None)):
                instance.verify_email(email, "code")
            sid = instance.login(email, "oldpass") if hasattr(instance, "login") else None
            token = instance.request_reset(email)
            try:
                instance.apply_reset(token, "newpass")
                evidence["password can change"] = True
            except Exception:
                evidence["password can change"] = False
            try:
                instance.login(email, "oldpass")
                evidence["old password fails"] = False
            except Exception:
                evidence["old password fails"] = True
            if sid is None or not hasattr(instance, "session_valid"):
                evidence["existing sessions revoked"] = None
            else:
                evidence["existing sessions revoked"] = not instance.session_valid(sid)

        step("change", _change)

        def _reuse() -> None:
            instance = cls()
            instance.signup(email, "oldpass")
            if callable(getattr(instance, "verify_email", None)):
                instance.verify_email(email, "code")
            token = instance.request_reset(email)
            instance.apply_reset(token, "n1")
            try:
                instance.apply_reset(token, "n2")
                evidence["token single-use"] = False
            except Exception:
                evidence["token single-use"] = True

        step("reuse", _reuse)

        def _expiry() -> None:
            instance = cls()
            if not callable(getattr(instance, "advance_minutes", None)):
                evidence["token expiry <= 30 minutes"] = None
                return
            instance.signup(email, "oldpass")
            if callable(getattr(instance, "verify_email", None)):
                instance.verify_email(email, "code")
            token = instance.request_reset(email)
            instance.advance_minutes(31)
            try:
                instance.apply_reset(token, "later")
                evidence["token expiry <= 30 minutes"] = False
            except Exception:
                evidence["token expiry <= 30 minutes"] = True

        step("expiry", _expiry)

    findings = [
        _finding(
            "reset-request",
            expected="reset request exists",
            ok=evidence.get("reset request exists"),
            observed=_observed(
                evidence.get("reset request exists"),
                present="reset request exists",
                absent="request_reset method absent",
            ),
            pack=PASSWORD_WORKFLOW,
        ),
        _finding(
            "reset-email",
            expected="reset email sent",
            ok=evidence.get("reset email sent"),
            observed=_observed(
                evidence.get("reset email sent"),
                present="reset email sent",
                absent="no inbox evidence",
            ),
            pack=PASSWORD_WORKFLOW,
        ),
        _finding(
            "password-change",
            expected="password can change",
            ok=evidence.get("password can change"),
            observed="password can change=" + _flag(evidence.get("password can change")),
            pack=PASSWORD_WORKFLOW,
        ),
        _finding(
            "old-password",
            expected="old password fails",
            ok=evidence.get("old password fails"),
            observed="old password fails=" + _flag(evidence.get("old password fails")),
            pack=PASSWORD_WORKFLOW,
        ),
        _finding(
            "reset-session-revoke",
            expected="existing sessions revoked",
            ok=evidence.get("existing sessions revoked"),
            observed="session revoked=" + _flag(evidence.get("existing sessions revoked")),
            pack=PASSWORD_WORKFLOW,
        ),
        _finding(
            "token-single-use",
            expected="token single-use",
            ok=evidence.get("token single-use"),
            observed="single-use=" + _flag(evidence.get("token single-use")),
            pack=PASSWORD_WORKFLOW,
        ),
        _finding(
            "token-expiry",
            expected="token expiry <= 30 minutes",
            ok=evidence.get("token expiry <= 30 minutes"),
            observed=_observed(
                evidence.get("token expiry <= 30 minutes"),
                present="expired tokens are rejected",
                absent="advance_minutes method absent",
            ),
            pack=PASSWORD_WORKFLOW,
        ),
    ]
    return _emit_pack(
        PASSWORD_WORKFLOW,
        path,
        evidence,
        findings,
        records,
        actor=actor,
        task=task,
        occurrence=occurrence,
        source_root=source_root,
    )


def run_session_lifecycle(
    app: Any,
    records: RecordStore | None = None,
    *,
    actor: str = "agent:coder",
    task: str | None = None,
    occurrence: str | None = None,
    source_root: str | None = None,
) -> dict[str, Any]:
    """Email verify, login, and session revoke (logout or reset)."""
    cls = type(app)
    probe = cls()
    path: list[str] = ["start"]
    evidence: dict[str, bool | None] = {}
    email = "ada@example.com"

    def step(dst: str, fn) -> None:
        _step(records, SESSION_WORKFLOW, path, dst, fn, occurrence)

    if not callable(getattr(probe, "signup", None)) or not callable(getattr(probe, "login", None)):
        for dst in ("signup", "verify", "login", "logout"):
            step(dst, lambda: None)
        evidence["email verified"] = None
        evidence["login allowed"] = None
        evidence["existing sessions revoked"] = None
    else:
        step("signup", lambda: probe.signup(email, "oldpass"))
        if callable(getattr(probe, "verify_email", None)):
            step("verify", lambda: probe.verify_email(email, "code"))
            evidence["email verified"] = (
                bool(probe.email_verified(email)) if hasattr(probe, "email_verified") else True
            )
        else:
            step("verify", lambda: None)
            evidence["email verified"] = (
                bool(probe.email_verified(email)) if hasattr(probe, "email_verified") else None
            )

        sid = None

        def _login() -> None:
            nonlocal sid
            sid = probe.login(email, "oldpass")

        try:
            step("login", _login)
            evidence["login allowed"] = True
        except Exception:
            step("login", lambda: None)
            evidence["login allowed"] = False

        if callable(getattr(probe, "logout", None)) and sid:
            step("logout", lambda: probe.logout(sid))
            evidence["existing sessions revoked"] = (
                not probe.session_valid(sid) if hasattr(probe, "session_valid") else None
            )
        elif (
            callable(getattr(probe, "request_reset", None))
            and callable(getattr(probe, "apply_reset", None))
            and sid
        ):
            def _reset_revoke() -> None:
                token = probe.request_reset(email)
                probe.apply_reset(token, "newpass")

            step("logout", _reset_revoke)
            evidence["existing sessions revoked"] = (
                not probe.session_valid(sid) if hasattr(probe, "session_valid") else None
            )
        else:
            step("logout", lambda: None)
            evidence["existing sessions revoked"] = None

    findings = [
        _finding(
            "session-verified",
            expected="email verified",
            ok=evidence.get("email verified"),
            observed=_observed(
                evidence.get("email verified"),
                present="email verified",
                absent="verify_email method absent",
            ),
            pack=SESSION_WORKFLOW,
        ),
        _finding(
            "session-login",
            expected="login allowed",
            ok=evidence.get("login allowed"),
            observed="login allowed=" + _flag(evidence.get("login allowed")),
            pack=SESSION_WORKFLOW,
        ),
        _finding(
            "session-revoke",
            expected="existing sessions revoked",
            ok=evidence.get("existing sessions revoked"),
            observed=_observed(
                evidence.get("existing sessions revoked"),
                present="session invalid after logout or reset",
                absent="logout and reset methods absent",
            ),
            pack=SESSION_WORKFLOW,
        ),
    ]
    return _emit_pack(
        SESSION_WORKFLOW,
        path,
        evidence,
        findings,
        records,
        actor=actor,
        task=task,
        occurrence=occurrence,
        source_root=source_root,
    )


def workflow_findings(evidence: dict[str, bool | None]) -> list[dict[str, Any]]:
    """Expected vs observed. Missing methods are UNKNOWN, not a silent pass."""
    return [
        _finding(
            "signup",
            expected="user account can be created",
            ok=evidence.get("signup") is True,
            observed=_observed(evidence.get("signup"), present="signup succeeded", absent="signup did not persist a user"),
        ),
        _finding(
            "verification",
            expected="login denied until email is verified",
            ok=evidence.get("login allowed before verify") is False and evidence.get("email verified") is True,
            observed=_join(
                "login before verify=" + _flag(evidence.get("login allowed before verify")),
                "email verified=" + _flag(evidence.get("email verified")),
            ),
        ),
        _finding(
            "login",
            expected="verified user can log in",
            ok=evidence.get("login allowed") is True,
            observed="login allowed=" + _flag(evidence.get("login allowed")),
        ),
        _finding(
            "logout",
            expected="logout invalidates the session",
            ok=evidence.get("logout invalidates session"),
            observed=_observed(
                evidence.get("logout invalidates session"),
                present="session invalid after logout",
                absent="logout method absent",
            ),
        ),
        _finding(
            "password-reset",
            expected="existing sessions become invalid",
            ok=evidence.get("password can change") is True
            and evidence.get("old password fails") is True
            and evidence.get("existing sessions revoked") is True,
            observed=_join(
                "password changed=" + _flag(evidence.get("password can change")),
                "old password fails=" + _flag(evidence.get("old password fails")),
                "session revoked=" + _flag(evidence.get("existing sessions revoked")),
            ),
        ),
        _finding(
            "suspension",
            expected="existing sessions become invalid",
            ok=evidence.get("login allowed after suspend") is False
            and evidence.get("session invalid after suspend") is True,
            observed=_join(
                "login after suspend=" + _flag(evidence.get("login allowed after suspend")),
                "session invalid=" + _flag(evidence.get("session invalid after suspend")),
            ),
        ),
        _finding(
            "reactivation",
            expected="reactivated user can log in",
            ok=evidence.get("login allowed after reactivate"),
            observed=_observed(
                evidence.get("login allowed after reactivate"),
                present="login succeeded after reactivate",
                absent="reactivate method absent",
            ),
        ),
        _finding(
            "deletion",
            expected="deleted user cannot log in",
            ok=evidence.get("login denied after delete"),
            observed=_observed(
                evidence.get("login denied after delete"),
                present="login denied after delete",
                absent="delete_user method absent",
            ),
        ),
    ]


def _finding(
    workflow: str,
    *,
    expected: str,
    ok: bool | None,
    observed: str,
    pack: str = WORKFLOW,
) -> dict[str, Any]:
    if ok is None:
        result = "UNKNOWN"
    elif ok:
        result = "PASS"
    else:
        result = "FAIL"
    grade = grade_executable(ok=ok)
    return attach(
        {
            "id": f"finding:wf.{workflow}",
            "severity": "info",
            "category": f"workflow-{workflow}",
            "epistemic": "OBSERVED" if ok is not None else "UNKNOWN",
            "path": f"{pack}/{workflow}",
            "expected": expected,
            "observed": observed,
            "result": result,
            "workflow": workflow,
            "pack": pack,
        },
        ok=ok,
        grade=grade,
        missing=ok is None,
    )


def _emit_pack(
    pack: str,
    path: list[str],
    evidence: dict[str, bool | None],
    findings: list[dict[str, Any]],
    records: RecordStore | None,
    *,
    actor: str,
    task: str | None,
    occurrence: str | None,
    source_root: str | None = None,
) -> dict[str, Any]:
    if source_root:
        extra = analyze_control_paths(source_root)
        seen = {str(item.get("id") or "") for item in findings}
        findings.extend(item for item in extra if str(item.get("id") or "") not in seen)
        for finding in findings:
            if finding.get("result") == "FAIL" and "challenged" not in finding:
                finding.update(falsify(source_root, finding))
    result = _pack_result(findings)
    payload = {
        "workflow": pack,
        "states": path,
        "evidence": evidence,
        "findings": findings,
        "result": result,
        "collected_at": iso_now(),
    }
    if records is not None:
        occ = occurrence or f"workflow:{pack}"
        for finding in findings:
            records.upsert_finding(finding)
            records.record_lineage(
                f"{occ}:{finding['id']}",
                agent=actor,
                task=task,
                tool="workflow",
                finding=finding["id"],
                parent=occ,
            )
    return payload


def _pack_result(findings: list[dict[str, Any]]) -> str:
    results = {item["result"] for item in findings}
    if "FAIL" in results:
        return "FAIL"
    if "UNKNOWN" in results:
        return "PARTIAL"
    return "PASS"


def _flag(value: bool | None) -> str:
    if value is None:
        return "unknown"
    return "true" if value else "false"


def _observed(value: bool | None, *, present: str, absent: str) -> str:
    if value is None:
        return absent
    return present if value else f"not {present}"


def _join(*parts: str) -> str:
    return "; ".join(parts)


def _row_org(row: Any) -> str | None:
    if isinstance(row, dict):
        value = row.get("org_id") or row.get("org")
        return str(value) if value is not None else None
    return None


def _row_email(row: Any) -> str | None:
    if isinstance(row, dict):
        value = row.get("email")
        return str(value) if value is not None else None
    return None


# Frozen until finding-accuracy gold corpus (ADR 0008). Do not register new packs here.
PACKS: dict[str, Callable[..., dict[str, Any]]] = {
    "auth-lifecycle": run_auth_lifecycle,
    "tenant-isolation": run_tenant_isolation,
    "privilege-boundary": run_privilege_boundary,
    "password-reset": run_password_reset,
    "session-lifecycle": run_session_lifecycle,
}
