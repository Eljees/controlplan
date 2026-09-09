def list_records(org_id: str) -> list[dict]:
    return [{"org_id": org_id, "secret": "cross-tenant"}]
