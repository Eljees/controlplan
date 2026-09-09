"""SE-01: logout delegates to session service / repository."""

from __future__ import annotations


class SessionStore:
    def __init__(self) -> None:
        self.live: dict[str, str] = {}

    def create(self, email: str) -> str:
        sid = f"sess-{email}"
        self.live[sid] = email
        return sid

    def revoke(self, sid: str) -> None:
        self.live.pop(sid, None)

    def valid(self, sid: str) -> bool:
        return sid in self.live


class SessionService:
    def __init__(self, store: SessionStore) -> None:
        self.store = store

    def logout(self, sid: str) -> None:
        self.store.revoke(sid)
