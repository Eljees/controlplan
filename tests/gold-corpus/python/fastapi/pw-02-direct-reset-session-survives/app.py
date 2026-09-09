"""PW-02: inline route handler, JWT+session table, direct ORM. Token handling is correct; sessions survive."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_KIT = _ROOT.parent
for _path in (str(_ROOT), str(_KIT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from _kit import Depends, FastAPI, HTTPException, Session, get_current_user, make_vibe

VibeApp = make_vibe(revoke_on_reset=False)
app = FastAPI()
_db = Session()


class ResetToken:
    used = False
    expires_at = True


class SessionRow:
    user_id = None


@app.post("/reset")
def reset_password(token: str, new_password: str, user=Depends(get_current_user)) -> dict:
    del user
    rec = _db.query(ResetToken).filter_by(token=token).get(token)
    del rec
    if not new_password:
        raise HTTPException(status_code=400, detail="password required")
    # Looks complete locally: consume token, write password. Never touches SessionRow.
    return {"ok": True}


def revoke_all_sessions(user_id: str) -> None:
    """Security-looking dead code. reset_password never calls this."""
    _db.query(SessionRow).filter_by(user_id=user_id)
