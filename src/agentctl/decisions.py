"""Design decisions (DEC-*). Session continuity without chat-log memory.

Stored in records.sqlite `design_decisions`, not ClaimStore or EntityStore.
Observer of writes vs recorded conflict phrases. Never part of authorize().
Recording a DEC does not create grants.
"""

from __future__ import annotations

from typing import Any

from control_kernel.ids import slugify


def make_decision_id(name: str | None, statement: str) -> str:
    raw = (name or "").strip()
    if raw.startswith("dec:"):
        raw = raw[4:]
    slug = slugify(raw or statement)
    return f"dec:{slug}"


def record_decision(
    records: Any,
    *,
    statement: str,
    why: str,
    task: str | None = None,
    workflows: list[str] | None = None,
    conflicts: list[str] | None = None,
    actor: str | None = None,
    decision_id: str | None = None,
    supersedes: str | None = None,
) -> dict[str, Any]:
    """Write a structured DEC row. Does not mint a claim or a grant."""
    text = str(statement or "").strip()
    reason = str(why or "").strip()
    if not text:
        raise ValueError("statement is required")
    if not reason:
        raise ValueError("why is required")
    row_id = make_decision_id(decision_id, text)
    predecessor = None
    if supersedes:
        predecessor = make_decision_id(str(supersedes), str(supersedes))
        records.mark_design_superseded(predecessor, by=row_id)
    row = records.upsert_design_decision(
        {
            "id": row_id,
            "statement": text,
            "why": reason,
            "task": task,
            "workflows": list(workflows or []),
            "conflicts": list(conflicts or []),
            "actor": actor,
            "status": "active",
            "superseded_by": None,
        }
    )
    _emit_recorded(records, row, predecessor=predecessor)
    return row


def conflicts_for(
    intent: dict[str, Any] | None,
    decisions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Write vs DEC.conflicts: intersecting requirement phrases.

    Workflow overlap alone is not a conflict (that is TASK DRIFT).
    """
    intent = intent or {}
    reqs = {str(item) for item in intent.get("requirements") or []}
    if not reqs:
        return []
    intent_task = intent.get("task")
    hits: list[dict[str, Any]] = []
    for dec in decisions:
        if str(dec.get("status") or "active") != "active":
            continue
        if dec.get("superseded_by"):
            continue
        dec_task = dec.get("task")
        if dec_task and intent_task and dec_task != intent_task:
            continue
        phrases = [str(item) for item in dec.get("conflicts") or []]
        matched = [phrase for phrase in phrases if phrase in reqs]
        if matched:
            hits.append({**dec, "matched": matched})
    return hits


def attach_conflicts(event: dict[str, Any], *, records: Any) -> dict[str, Any]:
    """Copy an artifact.changed event with DEC conflicts filled. Does not authorize."""
    if event.get("type") != "artifact.changed":
        return event
    payload = dict(event.get("payload") or {})
    if payload.get("conflicts"):
        return event if event.get("payload") is payload else {**event, "payload": payload}
    intent = payload.get("intent") or {}
    hits = conflicts_for(intent, records.list_design_decisions(status="active"))
    if not hits:
        return event
    payload["conflicts"] = _hit_summaries(hits)
    return {**event, "payload": payload}


def annotate_reported_conflicts(payload: dict[str, Any], *, records: Any) -> dict[str, Any]:
    """Attach DEC conflicts onto an inbound artifact.changed report before sqlite write."""
    if str(payload.get("type") or "") != "artifact.changed":
        return payload
    if payload.get("conflicts"):
        return payload
    intent = payload.get("intent")
    if not intent:
        return payload
    hits = conflicts_for(intent, records.list_design_decisions(status="active"))
    if not hits:
        return payload
    return {**payload, "conflicts": _hit_summaries(hits)}


def render_list(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "(none)\n"
    lines = []
    for row in rows:
        mark = "superseded" if row.get("status") == "superseded" else "active"
        lines.append(f"{row['id']}  {row['statement']}  [{mark}]")
    return "\n".join(lines) + "\n"


def _hit_summaries(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "id": hit["id"],
            "statement": hit["statement"],
            "matched": list(hit.get("matched") or []),
        }
        for hit in hits
    ]


def _emit_recorded(
    records: Any,
    row: dict[str, Any],
    *,
    predecessor: str | None,
) -> None:
    try:
        from control_kernel.events import ingest_reported_event, session_id_for

        occurrence = None
        task_id = row.get("task")
        if task_id and hasattr(records, "get_task_row"):
            task = records.get_task_row(task_id)
            if task:
                occurrence = task.get("occurrence")
        payload = {
            "type": "dec.recorded",
            "id": row["id"],
            "statement": row["statement"],
            "task": row.get("task"),
            "actor": row.get("actor"),
            "supersedes": predecessor,
        }
        if occurrence:
            payload["occurrence"] = occurrence
            session = session_id_for(occurrence)
            if session:
                payload["session"] = session
                records.ensure_session(str(session), actor=row.get("actor"))
        ingest_reported_event(records, payload)
    except Exception:
        return
