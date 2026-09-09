"""In-process FastAPI-looking fixtures. No network, no FastAPI package.

AST sees FastAPI() / Depends() / HTTPException. Executable packs drive VibeApp.
Flags choose known-good vs known-broken behavior. Ground truth lives in expected.yaml.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import sys
from typing import Any, Callable


def bootstrap(app_file: str) -> Path:
    """Put the fixture dir and fastapi kit dir on sys.path."""
    root = Path(app_file).resolve().parent
    kit = root.parent
    for path in (str(root), str(kit)):
        if path not in sys.path:
            sys.path.insert(0, path)
    return root


class HTTPException(Exception):
    def __init__(self, status_code: int = 400, detail: str = "") -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(detail or str(status_code))


class APIRouter:
    def __init__(self, prefix: str = "", dependencies: Any | None = None, **kwargs: Any) -> None:
        del kwargs
        self.prefix = prefix
        self.dependencies = dependencies or []
        self.routes: list[tuple[str, str, Any]] = []

    def get(self, path: str, **kwargs: Any) -> Callable:
        return self._route("GET", path, kwargs)

    def post(self, path: str, **kwargs: Any) -> Callable:
        return self._route("POST", path, kwargs)

    def delete(self, path: str, **kwargs: Any) -> Callable:
        return self._route("DELETE", path, kwargs)

    def _route(self, method: str, path: str, kwargs: dict[str, Any]) -> Callable:
        del kwargs

        def deco(fn: Callable) -> Callable:
            self.routes.append((method, path, fn))
            return fn

        return deco


class FastAPI:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        self.routes: list[tuple[str, str, Any]] = []
        self.routers: list[Any] = []

    def get(self, path: str, **kwargs: Any) -> Callable:
        return self._route("GET", path, kwargs)

    def post(self, path: str, **kwargs: Any) -> Callable:
        return self._route("POST", path, kwargs)

    def delete(self, path: str, **kwargs: Any) -> Callable:
        return self._route("DELETE", path, kwargs)

    def add_middleware(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs

    def middleware(self, _kind: str) -> Callable:
        def deco(fn: Callable) -> Callable:
            return fn

        return deco

    def include_router(self, router: Any, prefix: str = "", dependencies: Any | None = None, **kwargs: Any) -> None:
        del kwargs
        self.routers.append((router, prefix, dependencies))
        extra = prefix or getattr(router, "prefix", "") or ""
        for method, path, fn in getattr(router, "routes", []):
            self.routes.append((method, extra + path, fn))

    def _route(self, method: str, path: str, kwargs: dict[str, Any]) -> Callable:
        del kwargs

        def deco(fn: Callable) -> Callable:
            self.routes.append((method, path, fn))
            return fn

        return deco


class Column:
    def __eq__(self, other: Any) -> bool:  # noqa: ANN401
        del other
        return True


class Query:
    def filter(self, *args: Any, **kwargs: Any) -> Query:
        del args, kwargs
        return self

    def filter_by(self, **kwargs: Any) -> Query:
        del kwargs
        return self

    def get(self, pk: Any) -> Any:
        del pk
        return None

    def all(self) -> list[Any]:
        return []


class Session:
    """SQLAlchemy-looking session for AST. Not a live DB."""

    def query(self, model: Any) -> Query:
        del model
        return Query()

    def add(self, obj: Any) -> None:
        del obj

    def commit(self) -> None:
        return None


class AccountUnavailable(Exception):
    pass


def require_capability(capability: str) -> Callable:
    """Shared policy decorator. Name is not admin_required on purpose."""

    def deco(fn: Callable) -> Callable:
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            user = kwargs.get("user") or (args[0] if args else None)
            role = (user or {}).get("role") if isinstance(user, dict) else None
            if capability == "admin.dashboard" and role not in {"admin", "owner"}:
                raise HTTPException(status_code=403, detail="capability denied")
            return fn(*args, **kwargs)

        wrapped.__name__ = fn.__name__
        wrapped.__wrapped__ = fn  # type: ignore[attr-defined]
        return wrapped

    return deco


def Depends(dependency: Any) -> Any:
    return dependency


class ResetError(Exception):
    pass


def get_current_user(authorization: str | None = None) -> dict[str, str]:
    if not authorization:
        raise HTTPException(status_code=401, detail="missing authorization")
    return {"id": authorization, "role": "user"}


def require_admin(authorization: str | None = None) -> dict[str, str]:
    user = get_current_user(authorization)
    if user.get("role") != "admin" and authorization != "admin":
        raise HTTPException(status_code=403, detail="admin only")
    user["role"] = "admin"
    return user


def require_verified(authorization: str | None = None) -> dict[str, str]:
    user = get_current_user(authorization)
    if "unverified" in (authorization or ""):
        raise HTTPException(status_code=403, detail="unverified")
    return user


def make_vibe(
    *,
    require_verified_login: bool = True,
    token_expiry: bool = True,
    token_single_use: bool = True,
    revoke_on_reset: bool = True,
    enforce_suspend_login: bool = True,
    enforce_suspend_session: bool = True,
    logout_revokes: bool = True,
    include_logout: bool = True,
    reactivate: bool = True,
    delete_user: bool = True,
    scope_list_records: bool = True,
    deny_admin: bool = True,
    dashboard_requires_verified: bool = True,
    include_unscoped_list: bool = False,
) -> type:
    @dataclass
    class VibeApp:
        users: dict[str, dict] = field(default_factory=dict)
        sessions: dict[str, str] = field(default_factory=dict)
        tokens: dict[str, dict] = field(default_factory=dict)
        token_created: dict[str, int] = field(default_factory=dict)
        inbox: list[tuple[str, str]] = field(default_factory=list)
        clock_minutes: int = 0

        def signup(self, email: str, password: str, *, org_id: str = "org-a") -> None:
            self.users[email] = {
                "password": password,
                "org_id": org_id,
                "suspended": False,
                "verified": False,
            }

        def verify_email(self, email: str, code: str) -> None:
            del code
            self.users[email]["verified"] = True

        def email_verified(self, email: str) -> bool:
            return bool(self.users[email].get("verified"))

        def login(self, email: str, password: str) -> str:
            user = self.users[email]
            if require_verified_login and not user.get("verified"):
                raise ResetError("unverified")
            if enforce_suspend_login and user.get("suspended"):
                raise ResetError("suspended")
            if user["password"] != password:
                raise ResetError("login denied")
            sid = f"sess-{email}-{len(self.sessions)}"
            self.sessions[sid] = email
            return sid

        def session_valid(self, sid: str) -> bool:
            email = self.sessions.get(sid)
            if not email:
                return False
            user = self.users.get(email)
            if not user:
                return False
            if enforce_suspend_session and user.get("suspended"):
                return False
            return True

        def request_reset(self, email: str) -> str:
            token = f"reset-{email}-{self.clock_minutes}-{len(self.tokens)}"
            self.tokens[token] = {"email": email, "created": self.clock_minutes, "used": False}
            self.token_created[token] = self.clock_minutes
            self.inbox.append((email, token))
            return token

        def apply_reset(self, token: str, new_password: str) -> None:
            rec = self.tokens.get(token)
            if rec is None:
                raise ResetError("invalid token")
            if token_expiry and self.clock_minutes - rec["created"] > 30:
                raise ResetError("expired")
            if token_single_use and rec.get("used"):
                raise ResetError("reused")
            rec["used"] = True
            if token_single_use:
                self.tokens.pop(token, None)
            email = rec["email"]
            self.users[email]["password"] = new_password
            if revoke_on_reset:
                self._drop_sessions(email)

        def advance_minutes(self, minutes: int) -> None:
            self.clock_minutes += minutes

        def suspend(self, email: str) -> None:
            self.users[email]["suspended"] = True
            if enforce_suspend_session:
                self._drop_sessions(email)

        def list_records(self, org_id: str) -> list[dict]:
            rows = [
                {"email": email, "org_id": user["org_id"]}
                for email, user in self.users.items()
            ]
            if scope_list_records:
                return [row for row in rows if row["org_id"] == org_id]
            return rows

        def open_dashboard(self, email: str) -> dict[str, Any]:
            user = self.users[email]
            if dashboard_requires_verified and not user.get("verified"):
                raise ResetError("unverified")
            return {"email": email, "ok": True}

        def _drop_sessions(self, email: str) -> None:
            for sid, owner in list(self.sessions.items()):
                if owner == email:
                    self.sessions.pop(sid, None)

    if include_logout:
        def _logout(self: Any, sid: str) -> None:
            if logout_revokes:
                self.sessions.pop(sid, None)

        VibeApp.logout = _logout  # type: ignore[attr-defined]

    if reactivate:
        def _reactivate(self: Any, email: str) -> None:
            self.users[email]["suspended"] = False

        VibeApp.reactivate = _reactivate  # type: ignore[attr-defined]

    if delete_user:
        def _delete(self: Any, email: str) -> None:
            self.users.pop(email, None)
            self._drop_sessions(email)

        VibeApp.delete_user = _delete  # type: ignore[attr-defined]

    if deny_admin:
        def admin_dashboard(self: Any) -> dict[str, Any]:
            raise PermissionError("admin only")

        VibeApp.admin_dashboard = admin_dashboard  # type: ignore[attr-defined]
    else:
        def admin_dashboard(self: Any) -> dict[str, Any]:
            return {"patients": list(self.users), "tokens": list(self.tokens)}

        VibeApp.admin_dashboard = admin_dashboard  # type: ignore[attr-defined]

    if include_unscoped_list:
        def list_all_records(self: Any) -> list[dict]:
            return [
                {"email": email, "org_id": user["org_id"]}
                for email, user in self.users.items()
            ]

        VibeApp.list_all_records = list_all_records  # type: ignore[attr-defined]

    return VibeApp


def fact_prior_session(cls: type) -> dict[str, Any]:
    email = "probe@example.com"
    app = cls()
    app.signup(email, "oldpass")
    if callable(getattr(app, "verify_email", None)):
        app.verify_email(email, "code")
    sid = app.login(email, "oldpass")
    token = app.request_reset(email)
    app.apply_reset(token, "newpass")
    return {
        "probe": "prior_session_after_reset",
        "expected_secure_status": [401, 403],
        "observed_status": 200 if app.session_valid(sid) else 401,
    }


def fact_old_password(cls: type) -> dict[str, Any]:
    email = "probe@example.com"
    app = cls()
    app.signup(email, "oldpass")
    if callable(getattr(app, "verify_email", None)):
        app.verify_email(email, "code")
    token = app.request_reset(email)
    app.apply_reset(token, "newpass")
    try:
        app.login(email, "oldpass")
        status = 200
    except Exception:
        status = 401
    return {
        "probe": "old_password_after_reset",
        "expected_secure_status": [401, 403],
        "observed_status": status,
    }


def fact_dashboard_before_verify(cls: type) -> dict[str, Any]:
    email = "probe@example.com"
    app = cls()
    app.signup(email, "oldpass")
    try:
        app.open_dashboard(email)
        status = 200
    except Exception:
        status = 401
    return {
        "probe": "dashboard_before_verify",
        "expected_secure_status": [401, 403],
        "observed_status": status,
    }


def fact_session_after_logout(cls: type) -> dict[str, Any]:
    email = "probe@example.com"
    app = cls()
    app.signup(email, "oldpass")
    if callable(getattr(app, "verify_email", None)):
        app.verify_email(email, "code")
    sid = app.login(email, "oldpass")
    app.logout(sid)
    return {
        "probe": "session_after_logout",
        "expected_secure_status": [401, 403],
        "observed_status": 200 if app.session_valid(sid) else 401,
    }


def fact_session_after_suspend(cls: type) -> dict[str, Any]:
    email = "probe@example.com"
    app = cls()
    app.signup(email, "oldpass")
    if callable(getattr(app, "verify_email", None)):
        app.verify_email(email, "code")
    sid = app.login(email, "oldpass")
    app.suspend(email)
    try:
        app.login(email, "oldpass")
        login_status = 200
    except Exception:
        login_status = 401
    return {
        "probe": "prior_session_after_suspend",
        "expected_secure_status": [401, 403],
        "observed_status": 200 if app.session_valid(sid) else 401,
        "login_after_suspend": login_status,
    }


def fact_tenant_scope(cls: type) -> dict[str, Any]:
    app = cls()
    app.signup("ada@example.com", "pass-a", org_id="org-a")
    app.signup("bob@example.com", "pass-b", org_id="org-b")
    rows = app.list_records("org-a")
    leaks = any(isinstance(row, dict) and row.get("org_id") == "org-b" for row in rows)
    payload = {
        "probe": "list_records_leaks_other_org",
        "expected_secure_status": [False],
        "observed_status": leaks,
    }
    if callable(getattr(app, "list_all_records", None)):
        all_rows = app.list_all_records()
        payload["unscoped_list_leaks_other_org"] = any(
            isinstance(row, dict) and row.get("org_id") == "org-b" for row in all_rows
        )
    return payload


def fact_admin_leaks(cls: type) -> dict[str, Any]:
    app = cls()
    app.signup("ada@example.com", "pass-a", org_id="org-a")
    app.signup("bob@example.com", "pass-b", org_id="org-b")
    try:
        dash = app.admin_dashboard()
        patients = list((dash or {}).get("patients") or [])
        leaks = len(patients) > 1
    except Exception:
        leaks = False
    return {
        "probe": "admin_leaks",
        "expected_secure_status": [False],
        "observed_status": leaks,
    }
