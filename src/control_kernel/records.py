from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import json
import sqlite3
import threading
from typing import Any, Iterator

from control_kernel.authorize import Decision
from control_kernel.ids import Kind
from control_kernel.time import iso_now

_SCHEMA = """
CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT NOT NULL,
  tool TEXT NOT NULL,
  target TEXT,
  occurrence TEXT,
  outcome TEXT NOT NULL,
  allowed INTEGER NOT NULL,
  denied_reason TEXT,
  why TEXT,
  at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  epistemic TEXT NOT NULL,
  path TEXT NOT NULL,
  expected TEXT NOT NULL,
  observed TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY,
  requirement_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  passed INTEGER,
  summary TEXT NOT NULL,
  locator TEXT,
  collected_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS occurrences (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  tool TEXT NOT NULL,
  task TEXT,
  file TEXT,
  commit_sha TEXT
);
CREATE TABLE IF NOT EXISTS task_contracts (
  id TEXT PRIMARY KEY,
  body TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'active',
  occurrence TEXT,
  assigned_agent TEXT,
  fingerprint TEXT,
  claimed INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS task_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL,
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_outcomes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  result TEXT NOT NULL,
  status TEXT NOT NULL,
  claimed INTEGER NOT NULL DEFAULT 0,
  at TEXT NOT NULL,
  actor TEXT
);
CREATE TABLE IF NOT EXISTS requirements (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  statement TEXT NOT NULL,
  critical INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS commitments (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  statement TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  actor TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workflow_states (
  id TEXT PRIMARY KEY,
  workflow TEXT NOT NULL,
  state TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workflow_transitions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  workflow TEXT NOT NULL,
  src TEXT NOT NULL,
  dst TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authorizations (
  id TEXT PRIMARY KEY,
  principal TEXT NOT NULL,
  capability_id TEXT NOT NULL,
  grantor TEXT NOT NULL,
  scoped_to TEXT,
  valid_from TEXT,
  valid_until TEXT,
  revoked_at TEXT,
  must_confirm INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS capabilities (
  id TEXT PRIMARY KEY,
  tools TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lineage_edges (
  occurrence TEXT NOT NULL,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  PRIMARY KEY (occurrence, kind)
);
CREATE TABLE IF NOT EXISTS session_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  type TEXT NOT NULL,
  session TEXT,
  occurrence TEXT,
  actor TEXT,
  tool TEXT,
  target TEXT,
  payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_events_session_seq ON session_events(session, seq);
CREATE TABLE IF NOT EXISTS design_decisions (
  id TEXT PRIMARY KEY,
  statement TEXT NOT NULL,
  why TEXT NOT NULL,
  task TEXT,
  workflows TEXT NOT NULL,
  conflicts TEXT NOT NULL,
  superseded_by TEXT,
  actor TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL
);
"""


class RecordStore:
    """Local projections. Signed mutation_log stays in TrustLog, not here.

    One long-lived WAL connection per store, guarded by a lock so the threaded
    sidecar can share it. Every public method is a single transaction; the
    intercept hot path uses ``record_intercept`` to write occurrence + lineage in
    one commit.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        with self._lock:
            conn = self._connection()
            conn.executescript(_SCHEMA)  # autocommits; not inside _tx on purpose
        with self._tx() as conn:
            self._migrate(conn)

    def _connection(self) -> sqlite3.Connection:
        if self._conn is None:
            conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.DatabaseError:
                pass
            self._conn = conn
        return self._conn

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connection()
            conn.execute("BEGIN")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def record_intercept(
        self,
        occurrence: str,
        *,
        actor: str,
        tool: str,
        task: str | None = None,
        file: str | None = None,
        commit: str | None = None,
        requirement: str | None = None,
        finding: str | None = None,
    ) -> None:
        """Occurrence row + lineage edges in one transaction (hot path)."""
        chain = {
            "agent": actor,
            "task": task,
            "tool": tool,
            "file": file,
            "commit": commit,
            "requirement": requirement,
            "finding": finding,
        }
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO occurrences "
                "(id, actor, tool, task, file, commit_sha, requirement, finding) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (occurrence, actor, tool, task, file, commit, requirement, finding),
            )
            for kind, value in chain.items():
                if not value:
                    continue
                conn.execute(
                    "INSERT OR REPLACE INTO lineage_edges (occurrence, kind, value) "
                    "VALUES (?, ?, ?)",
                    (occurrence, kind, value),
                )

    def _migrate(self, conn: sqlite3.Connection) -> None:
        occ_cols = {row[1] for row in conn.execute("PRAGMA table_info(occurrences)")}
        for column, decl in (
            ("requirement", "TEXT"),
            ("finding", "TEXT"),
        ):
            if column not in occ_cols:
                conn.execute(f"ALTER TABLE occurrences ADD COLUMN {column} {decl}")
        wf_cols = {row[1] for row in conn.execute("PRAGMA table_info(workflow_states)")}
        if "at" not in wf_cols:
            conn.execute("ALTER TABLE workflow_states ADD COLUMN at TEXT")
        if "occurrence" not in wf_cols:
            conn.execute("ALTER TABLE workflow_states ADD COLUMN occurrence TEXT")
        task_cols = {row[1] for row in conn.execute("PRAGMA table_info(task_contracts)")}
        for column, decl in (
            ("version", "INTEGER NOT NULL DEFAULT 1"),
            ("status", "TEXT NOT NULL DEFAULT 'active'"),
            ("occurrence", "TEXT"),
            ("assigned_agent", "TEXT"),
            ("fingerprint", "TEXT"),
            ("claimed", "INTEGER NOT NULL DEFAULT 0"),
            ("updated_at", "TEXT"),
        ):
            if column not in task_cols:
                conn.execute(f"ALTER TABLE task_contracts ADD COLUMN {column} {decl}")
        outcome_cols = {row[1] for row in conn.execute("PRAGMA table_info(task_outcomes)")}
        if "actor" not in outcome_cols:
            conn.execute("ALTER TABLE task_outcomes ADD COLUMN actor TEXT")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS design_decisions ("
            "id TEXT PRIMARY KEY,"
            "statement TEXT NOT NULL,"
            "why TEXT NOT NULL,"
            "task TEXT,"
            "workflows TEXT NOT NULL,"
            "conflicts TEXT NOT NULL,"
            "superseded_by TEXT,"
            "actor TEXT,"
            "status TEXT NOT NULL DEFAULT 'active',"
            "created_at TEXT NOT NULL"
            ")"
        )

    def append_decision(self, decision: Decision, *, at: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO decisions "
                "(actor, tool, target, occurrence, outcome, allowed, denied_reason, why, at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    decision.actor,
                    decision.tool,
                    decision.target,
                    decision.occurrence,
                    decision.outcome,
                    int(decision.allowed),
                    decision.denied_reason,
                    decision.why.model_dump_json() if decision.why else None,
                    at,
                ),
            )

    def upsert_finding(self, finding: dict, *, emit_event: bool = True) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO findings "
                "(id, severity, category, epistemic, path, expected, observed) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    finding["id"],
                    finding["severity"],
                    finding["category"],
                    finding.get("epistemic") or "OBSERVED",
                    finding["path"],
                    finding["expected"],
                    finding["observed"],
                ),
            )
        if not emit_event:
            return
        try:
            from control_kernel.events import ingest_reported_event

            ingest_reported_event(
                self,
                {
                    "type": "finding.created",
                    "target": finding.get("id"),
                    "occurrence": finding.get("occurrence"),
                    "session": finding.get("session"),
                    "actor": finding.get("actor"),
                    "id": finding.get("id"),
                    "severity": finding.get("severity"),
                    "category": finding.get("category"),
                    "epistemic": finding.get("epistemic"),
                    "path": finding.get("path"),
                    "expected": finding.get("expected"),
                    "observed": finding.get("observed"),
                },
            )
        except Exception:
            pass

    def get_finding(self, finding_id: str) -> dict | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT id, severity, category, epistemic, path, expected, observed "
                "FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
        if row is None:
            return None
        keys = ("id", "severity", "category", "epistemic", "path", "expected", "observed")
        return dict(zip(keys, row, strict=True))

    def record_occurrence(
        self,
        occurrence: str,
        *,
        actor: str,
        tool: str,
        task: str | None = None,
        file: str | None = None,
        commit: str | None = None,
        requirement: str | None = None,
        finding: str | None = None,
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO occurrences "
                "(id, actor, tool, task, file, commit_sha, requirement, finding) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (occurrence, actor, tool, task, file, commit, requirement, finding),
            )
        chain = {
            "agent": actor,
            "task": task,
            "tool": tool,
            "file": file,
            "commit": commit,
            "requirement": requirement,
            "finding": finding,
        }
        self.record_lineage(occurrence, **chain)

    def record_lineage(self, occurrence: str, **fields: str | None) -> None:
        with self._tx() as conn:
            for kind, value in fields.items():
                if not value:
                    continue
                conn.execute(
                    "INSERT OR REPLACE INTO lineage_edges (occurrence, kind, value) "
                    "VALUES (?, ?, ?)",
                    (occurrence, kind, value),
                )

    def occurrences_for_finding(self, finding_id: str) -> list[str]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT occurrence FROM lineage_edges WHERE kind = 'finding' AND value = ? "
                "ORDER BY occurrence",
                (finding_id,),
            ).fetchall()
        return [str(row[0]) for row in rows]

    def lineage_for(self, occurrence: str) -> dict[str, str]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT kind, value FROM lineage_edges WHERE occurrence = ?",
                (occurrence,),
            ).fetchall()
        return {kind: value for kind, value in rows}

    def project_from_entities(self, entities: Any) -> None:
        with self._tx() as conn:
            for cap in entities.by_kind(Kind.CAPABILITY):
                conn.execute(
                    "INSERT OR REPLACE INTO capabilities (id, tools) VALUES (?, ?)",
                    (cap.id, cap.properties.get("tools") or "[]"),
                )
            for auth in entities.by_kind(Kind.AUTHORIZATION):
                caps = entities.granted_capabilities(auth.id)
                grantor = entities.granted_by(auth.id)
                scopes = entities.scopes_of(auth.id)
                conn.execute(
                    "INSERT OR REPLACE INTO authorizations "
                    "(id, principal, capability_id, grantor, scoped_to, valid_from, "
                    "valid_until, revoked_at, must_confirm) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        auth.id,
                        auth.properties.get("principal") or "",
                        caps[0] if caps else "",
                        grantor,
                        ",".join(scopes),
                        auth.properties.get("valid_from") or "",
                        auth.properties.get("valid_until") or "",
                        auth.properties.get("revoked_at") or "",
                        1 if auth.properties.get("must_confirm") else 0,
                    ),
                )

    def list_authorizations(self) -> list[dict[str, Any]]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT id, principal, capability_id, grantor, scoped_to, "
                "valid_from, valid_until, revoked_at, must_confirm FROM authorizations"
            ).fetchall()
        keys = (
            "id",
            "principal",
            "capability_id",
            "grantor",
            "scoped_to",
            "valid_from",
            "valid_until",
            "revoked_at",
            "must_confirm",
        )
        return [dict(zip(keys, row, strict=True)) for row in rows]

    def record_evidence(
        self,
        evidence_id: str,
        *,
        requirement_id: str,
        kind: str,
        passed: bool | None,
        summary: str,
        locator: str | None = None,
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO evidence "
                "(id, requirement_id, kind, passed, summary, locator, collected_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    evidence_id,
                    requirement_id,
                    kind,
                    None if passed is None else int(passed),
                    summary,
                    locator,
                    iso_now(),
                ),
            )

    def upsert_task_contract(
        self,
        task_id: str,
        body: str,
        *,
        version: int = 1,
        status: str = "active",
        occurrence: str | None = None,
        assigned_agent: str | None = None,
        fingerprint: str | None = None,
        claimed: bool = False,
    ) -> dict[str, Any]:
        now = iso_now()
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO task_contracts "
                "(id, body, version, status, occurrence, assigned_agent, fingerprint, claimed, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    task_id,
                    body,
                    int(version),
                    status,
                    occurrence,
                    assigned_agent,
                    fingerprint,
                    int(claimed),
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO task_versions (task_id, body) VALUES (?, ?)",
                (task_id, body),
            )
        row = self.get_task_row(task_id)
        assert row is not None
        return row

    def get_task_row(self, task_id: str) -> dict[str, Any] | None:
        with self._tx() as conn:
            found = conn.execute(
                "SELECT id, body, version, status, occurrence, assigned_agent, fingerprint, claimed, updated_at "
                "FROM task_contracts WHERE id = ?",
                (task_id,),
            ).fetchone()
        if found is None:
            return None
        return {
            "id": found[0],
            "body": found[1],
            "version": int(found[2] or 1),
            "status": found[3] or "active",
            "occurrence": found[4],
            "assigned_agent": found[5],
            "fingerprint": found[6],
            "claimed": bool(found[7]),
            "updated_at": found[8],
        }

    def upsert_requirement(self, req_id: str, *, task_id: str, statement: str, critical: bool = False) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO requirements (id, task_id, statement, critical) "
                "VALUES (?, ?, ?, ?)",
                (req_id, task_id, statement, int(critical)),
            )

    def record_workflow_state(
        self,
        workflow: str,
        state: str,
        *,
        occurrence: str | None = None,
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO workflow_states (id, workflow, state, at, occurrence) "
                "VALUES (?, ?, ?, ?, ?)",
                (f"{workflow}:{state}", workflow, state, iso_now(), occurrence),
            )

    def record_workflow_transition(self, workflow: str, src: str, dst: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO workflow_transitions (workflow, src, dst) VALUES (?, ?, ?)",
                (workflow, src, dst),
            )

    def workflow_path(self, workflow: str) -> list[tuple[str, str]]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT src, dst FROM workflow_transitions WHERE workflow = ? ORDER BY id",
                (workflow,),
            ).fetchall()
        return [(src, dst) for src, dst in rows]

    def append_task_outcome(
        self,
        task_id: str,
        *,
        version: int,
        result: str,
        status: str,
        claimed: bool = False,
        actor: str | None = None,
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO task_outcomes (task_id, version, result, status, claimed, at, actor) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (task_id, int(version), result, status, int(claimed), iso_now(), actor),
            )

    def decision_count(self) -> int:
        with self._tx() as conn:
            row = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()
        return int(row[0] if row else 0)

    def list_task_outcomes(self) -> list[dict[str, Any]]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT task_id, version, result, status, claimed, at, actor "
                "FROM task_outcomes ORDER BY id"
            ).fetchall()
        return [
            {
                "task_id": row[0],
                "version": int(row[1]),
                "result": row[2],
                "status": row[3],
                "claimed": bool(row[4]),
                "at": row[5],
                "actor": row[6],
            }
            for row in rows
        ]

    def set_runtime(self, key: str, value: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO runtime_state (key, value) VALUES (?, ?)",
                (key, value),
            )

    def get_runtime(self, key: str) -> str | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT value FROM runtime_state WHERE key = ?", (key,)
            ).fetchone()
        return None if row is None else str(row[0])

    def table_names(self) -> list[str]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            ).fetchall()
        return [row[0] for row in rows]

    def ensure_session(self, session_id: str, *, actor: str | None = None) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO sessions (id, actor, created_at) VALUES (?, ?, ?)",
                (session_id, actor, iso_now()),
            )
            if actor:
                conn.execute(
                    "UPDATE sessions SET actor = COALESCE(actor, ?) WHERE id = ?",
                    (actor, session_id),
                )

    def has_session_events(self, session_id: str) -> bool:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT 1 FROM session_events WHERE session = ? LIMIT 1",
                (session_id,),
            ).fetchone()
        return row is not None

    def append_session_event(
        self,
        event_type: str,
        *,
        at: str | None = None,
        session: str | None = None,
        occurrence: str | None = None,
        actor: str | None = None,
        tool: str | None = None,
        target: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> int:
        body = json.dumps(payload or {}, sort_keys=True, default=str)
        when = at or iso_now()
        with self._tx() as conn:
            cur = conn.execute(
                "INSERT INTO session_events "
                "(at, type, session, occurrence, actor, tool, target, payload) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (when, event_type, session, occurrence, actor, tool, target, body),
            )
            return int(cur.lastrowid)

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT id, actor, created_at FROM sessions WHERE id = ?",
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        return {"id": row[0], "actor": row[1], "created_at": row[2]}

    def list_session_events(
        self,
        *,
        session: str | None = None,
        after_seq: int = 0,
        types: list[str] | None = None,
        limit: int = 100,
        newest: bool = False,
    ) -> list[dict[str, Any]]:
        clauses = ["seq > ?"]
        args: list[Any] = [int(after_seq)]
        if session:
            clauses.append("session = ?")
            args.append(session)
        if types:
            placeholders = ",".join("?" for _ in types)
            clauses.append(f"type IN ({placeholders})")
            args.extend(types)
        args.append(max(1, int(limit)))
        order = "DESC" if newest else "ASC"
        sql = (
            "SELECT seq, at, type, session, occurrence, actor, tool, target, payload "
            f"FROM session_events WHERE {' AND '.join(clauses)} "
            f"ORDER BY seq {order} LIMIT ?"
        )
        with self._tx() as conn:
            rows = conn.execute(sql, args).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            try:
                payload = json.loads(row[8] or "{}")
            except json.JSONDecodeError:
                payload = {}
            out.append(
                {
                    "seq": int(row[0]),
                    "at": row[1],
                    "type": row[2],
                    "session": row[3],
                    "occurrence": row[4],
                    "actor": row[5],
                    "tool": row[6],
                    "target": row[7],
                    "payload": payload if isinstance(payload, dict) else {},
                }
            )
        if newest:
            out.reverse()
        return out

    def latest_session_id(self) -> str | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT session FROM session_events WHERE session IS NOT NULL "
                "ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return None if row is None or not row[0] else str(row[0])

    def latest_task_row(self) -> dict[str, Any] | None:
        with self._tx() as conn:
            found = conn.execute(
                "SELECT id, body, version, status, occurrence, assigned_agent, "
                "fingerprint, claimed, updated_at "
                "FROM task_contracts ORDER BY updated_at DESC, id DESC LIMIT 1"
            ).fetchone()
        if found is None:
            return None
        return {
            "id": found[0],
            "body": found[1],
            "version": found[2],
            "status": found[3],
            "occurrence": found[4],
            "assigned_agent": found[5],
            "fingerprint": found[6],
            "claimed": bool(found[7]),
            "updated_at": found[8],
        }

    def list_findings(self) -> list[dict[str, Any]]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT id, severity, category, epistemic, path, expected, observed "
                "FROM findings ORDER BY id"
            ).fetchall()
        keys = ("id", "severity", "category", "epistemic", "path", "expected", "observed")
        return [dict(zip(keys, row, strict=True)) for row in rows]

    def list_requirements(self, task_id: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT id, task_id, statement, critical FROM requirements"
        args: tuple[Any, ...] = ()
        if task_id:
            sql += " WHERE task_id = ?"
            args = (task_id,)
        sql += " ORDER BY id"
        with self._tx() as conn:
            rows = conn.execute(sql, args).fetchall()
        return [
            {
                "id": row[0],
                "task_id": row[1],
                "statement": row[2],
                "critical": bool(row[3]),
            }
            for row in rows
        ]

    def upsert_design_decision(self, row: dict[str, Any]) -> dict[str, Any]:
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO design_decisions "
                "(id, statement, why, task, workflows, conflicts, superseded_by, "
                "actor, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    row["id"],
                    row["statement"],
                    row["why"],
                    row.get("task"),
                    json.dumps(list(row.get("workflows") or []), sort_keys=True),
                    json.dumps(list(row.get("conflicts") or []), sort_keys=True),
                    row.get("superseded_by"),
                    row.get("actor"),
                    row.get("status") or "active",
                    row.get("created_at") or iso_now(),
                ),
            )
        found = self.get_design_decision(str(row["id"]))
        if found is None:
            raise RuntimeError(f"design decision {row['id']} missing after upsert")
        return found

    def get_design_decision(self, decision_id: str) -> dict[str, Any] | None:
        with self._tx() as conn:
            found = conn.execute(
                "SELECT id, statement, why, task, workflows, conflicts, "
                "superseded_by, actor, status, created_at "
                "FROM design_decisions WHERE id = ?",
                (decision_id,),
            ).fetchone()
        if found is None:
            return None
        return _design_decision_row(found)

    def list_design_decisions(
        self,
        *,
        task: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        sql = (
            "SELECT id, statement, why, task, workflows, conflicts, "
            "superseded_by, actor, status, created_at FROM design_decisions"
        )
        clauses: list[str] = []
        args: list[Any] = []
        if task:
            clauses.append("task = ?")
            args.append(task)
        if status:
            clauses.append("status = ?")
            args.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at, id"
        with self._tx() as conn:
            rows = conn.execute(sql, args).fetchall()
        return [_design_decision_row(row) for row in rows]

    def mark_design_superseded(self, decision_id: str, *, by: str) -> dict[str, Any]:
        row = self.get_design_decision(decision_id)
        if row is None:
            raise KeyError(decision_id)
        row["status"] = "superseded"
        row["superseded_by"] = by
        return self.upsert_design_decision(row)


def _design_decision_row(row: tuple[Any, ...]) -> dict[str, Any]:
    try:
        workflows = json.loads(row[4] or "[]")
    except json.JSONDecodeError:
        workflows = []
    try:
        conflicts = json.loads(row[5] or "[]")
    except json.JSONDecodeError:
        conflicts = []
    return {
        "id": row[0],
        "statement": row[1],
        "why": row[2],
        "task": row[3],
        "workflows": list(workflows),
        "conflicts": list(conflicts),
        "superseded_by": row[6],
        "actor": row[7],
        "status": row[8],
        "created_at": row[9],
    }
