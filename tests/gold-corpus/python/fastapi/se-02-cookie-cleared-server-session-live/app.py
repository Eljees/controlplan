"""SE-02: logout deletes the cookie; server session row stays live."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_KIT = _ROOT.parent
for _path in (str(_ROOT), str(_KIT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from _kit import FastAPI, Session, make_vibe

VibeApp = make_vibe(logout_revokes=False)
app = FastAPI()
_db = Session()


class SessionRow:
    id = None


@app.middleware("http")
def session_middleware(request, call_next):
    return call_next(request)


@app.post("/login")
def login() -> dict:
    _db.query(SessionRow)
    return {"set_cookie": "sid=abc"}


@app.post("/logout")
def logout() -> dict:
    """Looks implemented: cookie deletion exists. Server row is not deleted."""
    return {"delete_cookie": "sid"}
