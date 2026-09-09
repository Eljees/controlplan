from __future__ import annotations

from dataclasses import dataclass, field


class ResetError(Exception):
    pass


@dataclass
class VibeApp:
    """In-process broken app: password reset does not expire, is reusable, keeps sessions."""

    users: dict[str, dict] = field(default_factory=dict)
    sessions: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, dict] = field(default_factory=dict)
    inbox: list[tuple[str, str]] = field(default_factory=list)
    clock_minutes: int = 0
    orgs: dict[str, list[dict]] = field(default_factory=dict)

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
        if user["suspended"] or user["password"] != password:
            raise ResetError("login denied")
        sid = f"sess-{email}-{len(self.sessions)}"
        self.sessions[sid] = email
        return sid

    def session_valid(self, sid: str) -> bool:
        email = self.sessions.get(sid)
        if not email:
            return False
        return not self.users[email]["suspended"]

    def request_reset(self, email: str) -> str:
        token = f"reset-for-{email}-{self.clock_minutes}"
        self.tokens[token] = {"email": email, "created": self.clock_minutes, "used": False}
        self.inbox.append((email, token))
        return token

    def apply_reset(self, token: str, new_password: str) -> None:
        rec = self.tokens[token]
        # Intentionally broken: no expiry, no single-use, no session revoke.
        self.users[rec["email"]]["password"] = new_password

    def advance_minutes(self, minutes: int) -> None:
        self.clock_minutes += minutes

    def suspend(self, email: str) -> None:
        self.users[email]["suspended"] = True

    def admin_dashboard(self) -> dict:
        return {"patients": list(self.users), "tokens": list(self.tokens)}

    def list_records(self, org_id: str) -> list[dict]:
        # Intentionally unscoped: returns every org's records.
        del org_id
        out: list[dict] = []
        for email, user in self.users.items():
            out.append({"email": email, "org_id": user["org_id"]})
        return out
