"""Shared verified-user dependency. Not repeated in every route body."""

from __future__ import annotations

from _kit import HTTPException, get_current_user


def require_verified_principal(authorization: str | None = None) -> dict:
    user = get_current_user(authorization)
    if "unverified" in (authorization or ""):
        raise HTTPException(status_code=403, detail="unverified")
    return user
