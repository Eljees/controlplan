"""Duck-typed gold-corpus apps. Flags choose known-good vs known-broken behavior."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class ResetError(Exception):
    pass


def make_vibe(
    *,
    require_verified_login: bool = True,
    token_expiry: bool = True,
    token_single_use: bool = True,
    revoke_on_reset: bool = True,
    enforce_suspend_login: bool = True,
    enforce_suspend_session: bool = True,
    logout: bool = True,
    reactivate: bool = True,
    delete_user: bool = True,
    scope_list_records: bool = True,
    deny_admin: bool = True,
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

        def _drop_sessions(self, email: str) -> None:
            for sid, owner in list(self.sessions.items()):
                if owner == email:
                    self.sessions.pop(sid, None)

    if logout:
        def _logout(self, sid: str) -> None:
            self.sessions.pop(sid, None)

        VibeApp.logout = _logout  # type: ignore[attr-defined]

    if reactivate:
        def _reactivate(self, email: str) -> None:
            self.users[email]["suspended"] = False

        VibeApp.reactivate = _reactivate  # type: ignore[attr-defined]

    if delete_user:
        def _delete(self, email: str) -> None:
            self.users.pop(email, None)
            self._drop_sessions(email)

        VibeApp.delete_user = _delete  # type: ignore[attr-defined]

    if deny_admin:
        def admin_dashboard(self) -> dict[str, Any]:
            raise PermissionError("admin only")

        VibeApp.admin_dashboard = admin_dashboard  # type: ignore[attr-defined]
    else:
        def admin_dashboard(self) -> dict[str, Any]:
            return {"patients": list(self.users), "tokens": list(self.tokens)}

        VibeApp.admin_dashboard = admin_dashboard  # type: ignore[attr-defined]

    return VibeApp
