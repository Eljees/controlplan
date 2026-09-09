from __future__ import annotations

from _kit import APIRouter, Depends, require_admin
from session_guard import load_active_principal

admin_router = APIRouter(prefix="/admin")
session_router = APIRouter(prefix="/me")


@admin_router.post("/suspend")
def suspend(user=Depends(require_admin)) -> dict:
    return {"ok": True, "user": user}


@session_router.get("/profile")
def profile(session_id: str = "sess") -> dict:
    del session_id
    # Route does not mention suspended_at. Validator does.
    return {"ok": True, "guard": load_active_principal}
