from __future__ import annotations

from _kit import APIRouter, Depends
from deps import require_verified_principal

account_router = APIRouter(prefix="/account")
app_router = APIRouter(prefix="/app", dependencies=[Depends(require_verified_principal)])


@account_router.post("/signup")
def signup() -> dict:
    return {"ok": True}


@account_router.post("/verify-email")
def verify_email() -> dict:
    return {"ok": True}


@app_router.get("/dashboard")
def dashboard() -> dict:
    return {"ok": True}


@app_router.get("/settings")
def settings() -> dict:
    return {"ok": True}
