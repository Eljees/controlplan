from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import json
import sqlite3
from uuid import uuid4

from pydantic import BaseModel, Field

from control_kernel.entities import EntityStore



class PromotionDenied(RuntimeError):
    """Claims must not become grants (I3)."""


class Claim(BaseModel):
    id: str
    statement: str
    asserted_by: str
    method: str
    about: list[str] = Field(default_factory=list)
    promoted: bool = False
    created_at: str


class ClaimGraph(BaseModel):
    version: str = "0.1"
    claims: dict[str, Claim] = Field(default_factory=dict)


class ClaimStore:
    """Heuristic statements. Never an Authorization."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._graph = ClaimGraph()
        if self.path.exists():
            self._load()

    def get(self, claim_id: str) -> Claim | None:
        return self._graph.claims.get(claim_id)

    def upsert(
        self,
        *,
        statement: str,
        asserted_by: str,
        method: str,
        about: list[str] | None = None,
    ) -> Claim:
        claim = Claim(
            id=f"claim:{uuid4().hex[:12]}",
            statement=statement,
            asserted_by=asserted_by,
            method=method,
            about=list(about or []),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self._graph.claims[claim.id] = claim
        self._persist()
        return claim

    def promote_to_grant(
        self,
        claim_id: str,
        *,
        entities: EntityStore,
        principal: str,
        capability: str,
        asserted_by: str,
    ) -> None:
        """There is no path from a claim to an Authorization row."""
        del claim_id, entities, principal, capability, asserted_by
        raise PromotionDenied("claims cannot create grants")

    def _load(self) -> None:
        try:
            conn = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)
            try:
                rows = conn.execute(
                    "SELECT id, statement, asserted_by, method, about, promoted, created_at "
                    "FROM claims"
                ).fetchall()
            finally:
                conn.close()
        except (OSError, sqlite3.Error):
            self._graph = ClaimGraph()
            return
        graph = ClaimGraph()
        try:
            for row in rows:
                graph.claims[row[0]] = Claim(
                    id=row[0],
                    statement=row[1],
                    asserted_by=row[2],
                    method=row[3],
                    about=json.loads(row[4]),
                    promoted=bool(row[5]),
                    created_at=row[6],
                )
        except (TypeError, ValueError, json.JSONDecodeError):
            self._graph = ClaimGraph()
            return
        self._graph = graph

    def _persist(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        if tmp.exists():
            tmp.unlink()
        conn = sqlite3.connect(tmp)
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS claims ("
                "id TEXT PRIMARY KEY,"
                "statement TEXT NOT NULL,"
                "asserted_by TEXT NOT NULL,"
                "method TEXT NOT NULL,"
                "about TEXT NOT NULL,"
                "promoted INTEGER NOT NULL DEFAULT 0,"
                "created_at TEXT NOT NULL"
                ")"
            )
            for claim in self._graph.claims.values():
                conn.execute(
                    "INSERT INTO claims "
                    "(id, statement, asserted_by, method, about, promoted, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        claim.id,
                        claim.statement,
                        claim.asserted_by,
                        claim.method,
                        json.dumps(claim.about),
                        int(claim.promoted),
                        claim.created_at,
                    ),
                )
            conn.commit()
        finally:
            conn.close()
        tmp.replace(self.path)

