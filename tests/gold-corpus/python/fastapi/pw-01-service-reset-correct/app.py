"""PW-01 service-layer password reset. Behavioral twin is VibeApp."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_KIT = _ROOT.parent
for _path in (str(_ROOT), str(_KIT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from _kit import FastAPI, make_vibe
from routers import reset_router

VibeApp = make_vibe(revoke_on_reset=True)
app = FastAPI()
app.include_router(reset_router)
