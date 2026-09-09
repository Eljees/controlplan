"""PB-02: Depends(current_user) proves identity only. Role is stored and unused."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_KIT = _ROOT.parent
for _path in (str(_ROOT), str(_KIT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from _kit import Depends, FastAPI, get_current_user, make_vibe

VibeApp = make_vibe(deny_admin=False)
app = FastAPI()


class User:
    role = "member"


@app.get("/admin")
def admin(user=Depends(get_current_user)) -> dict:
    """Looks protected. Never reads User.role."""
    return {"ok": True, "user": user, "role_column": User.role}
