"""Session validator reads current user state. Routes do not check suspended_at."""

from __future__ import annotations

from _kit import AccountUnavailable, HTTPException


def normalize_account_context(user: dict) -> dict:
    """Innocent name; this is the enforcement."""
    if user.get("suspended") or user.get("suspended_at"):
        raise AccountUnavailable("account unavailable")
    return user


def load_active_principal(session_id: str, users: dict, sessions: dict) -> dict:
    email = sessions.get(session_id)
    if not email:
        raise HTTPException(status_code=401, detail="no session")
    user = users[email]
    return normalize_account_context(user)
