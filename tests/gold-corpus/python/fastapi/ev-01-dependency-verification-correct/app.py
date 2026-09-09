"""EV-01: multiple routers; verified-only routes share a dependency."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_KIT = _ROOT.parent
for _path in (str(_ROOT), str(_KIT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from _kit import FastAPI, make_vibe
from routers import account_router, app_router

VibeApp = make_vibe(dashboard_requires_verified=True)
app = FastAPI()
app.include_router(account_router)
app.include_router(app_router)
