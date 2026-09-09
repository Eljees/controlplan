from __future__ import annotations

from _kit import APIRouter, Depends, get_current_user
from sessions import SessionService, SessionStore

auth_router = APIRouter(prefix="/auth", dependencies=[Depends(get_current_user)])
_service = SessionService(SessionStore())


@auth_router.post("/login")
def login() -> dict:
    return {"ok": True}


@auth_router.post("/logout")
def logout() -> dict:
    _service.logout("resolved-session")
    return {"ok": True}
