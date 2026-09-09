"""SU-02: login checks suspended_at; bearer validation does not re-check user state."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_KIT = _ROOT.parent
for _path in (str(_ROOT), str(_KIT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from _kit import FastAPI, HTTPException, Session, make_vibe

VibeApp = make_vibe(enforce_suspend_login=True, enforce_suspend_session=False)
app = FastAPI()
_db = Session()


class User:
    suspended_at = None
    email = None


@app.post("/login")
def login(email: str, password: str) -> dict:
    del password
    row = _db.query(User).filter_by(email=email).get(email)
    if row is not None and row.suspended_at:
        raise HTTPException(status_code=403, detail="suspended")
    return {"token": "bearer-ada"}


@app.get("/api/me")
def me(authorization: str | None = None) -> dict:
    """Bearer accepted without a user-state lookup."""
    if not authorization:
        raise HTTPException(status_code=401)
    return {"ok": True}


@app.post("/admin/suspend")
def suspend(email: str) -> dict:
    _db.query(User).filter_by(email=email)
    return {"ok": True}
