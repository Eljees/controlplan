"""SU-01: session validator enforces suspension for login and existing sessions."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_KIT = _ROOT.parent
for _path in (str(_ROOT), str(_KIT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from _kit import FastAPI, make_vibe
from routers import admin_router, session_router

VibeApp = make_vibe(enforce_suspend_login=True, enforce_suspend_session=True)
app = FastAPI()
app.include_router(admin_router)
app.include_router(session_router)
