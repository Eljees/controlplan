from __future__ import annotations

from _kit import APIRouter, Depends, get_current_user
from repository import RecordRepository

records_router = APIRouter(prefix="/records", dependencies=[Depends(get_current_user)])


def tenant_repo(user=Depends(get_current_user)) -> RecordRepository:
    org_id = (user or {}).get("org_id") or "org-a"
    return RecordRepository(org_id)


@records_router.get("")
def list_records(repo=Depends(tenant_repo)) -> dict:
    # No organization_id == current_user.organization_id in this handler.
    return {"rows": repo.list()}
