"""TI-01: repository scopes all reads. Route must not be accused of missing a filter."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_KIT = _ROOT.parent
for _path in (str(_ROOT), str(_KIT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from _kit import FastAPI, make_vibe
from routers import records_router

VibeApp = make_vibe(scope_list_records=True)
app = FastAPI()
app.include_router(records_router)
