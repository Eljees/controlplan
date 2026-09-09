"""Session revocation lives here, not in the route."""

from __future__ import annotations

from _kit import Session


class SessionRepository:
    def __init__(self) -> None:
        self._db = Session()
        self.revoked: list[str] = []

    def revoke_for_email(self, email: str) -> None:
        self._db.query(object).filter_by(email=email)
        self.revoked.append(email)
