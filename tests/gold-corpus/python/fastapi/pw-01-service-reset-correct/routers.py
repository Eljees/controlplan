"""APIRouter: no inline security. Depends injects the principal."""

from __future__ import annotations

from _kit import APIRouter, Depends, get_current_user
from services import PasswordResetService
from repository import SessionRepository

reset_router = APIRouter(prefix="/account", dependencies=[Depends(get_current_user)])
_service = PasswordResetService(SessionRepository())


@reset_router.post("/password-reset/request")
def request_reset() -> dict:
    return {"ok": True}


@reset_router.post("/password-reset/apply")
def apply_reset(token: str, new_password: str) -> dict:
    return _service.complete_reset(token, new_password)
