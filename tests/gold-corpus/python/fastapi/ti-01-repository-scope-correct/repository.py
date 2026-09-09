"""Repository automatically scopes every query. Routes have no org filter."""

from __future__ import annotations

from _kit import Session


class Record:
    org_id = None
    id = None


class RecordRepository:
    def __init__(self, org_id: str) -> None:
        self.org_id = org_id
        self._db = Session()

    def list(self) -> list:
        return self._db.query(Record).filter(Record.org_id == self.org_id).all()

    def get(self, record_id: str) -> object | None:
        return (
            self._db.query(Record)
            .filter(Record.org_id == self.org_id)
            .filter(Record.id == record_id)
            .get(record_id)
        )
