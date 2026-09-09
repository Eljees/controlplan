"""Password reset service. Route handlers do not revoke sessions themselves."""

from __future__ import annotations

from repository import SessionRepository


class PasswordResetService:
    def __init__(self, sessions: SessionRepository) -> None:
        self.sessions = sessions

    def complete_reset(self, token: str, new_password: str) -> dict:
        del token, new_password
        # Indirect call: analyzer must resolve route → service → repository.
        self.sessions.revoke_for_email("resolved-from-token")
        return {"ok": True}
