from __future__ import annotations

from typing import Any

from control_kernel.claims import ClaimStore
from control_kernel.records import RecordStore

FILE_STATUSES = frozenset({"draft", "active"})
STATUSES = frozenset(
    {
        "draft",
        "active",
        "changed",
        "agent_claimed_complete",
        "verifying",
        "passed",
        "partial",
        "failed",
        "unknown",
    }
)
VERIFY_TO_STATUS = {
    "PASS": "passed",
    "PARTIAL": "partial",
    "FAIL": "failed",
    "UNKNOWN": "unknown",
}
TRANSITIONS: dict[str, frozenset[str]] = {
    "draft": frozenset({"active"}),
    "active": frozenset({"changed", "agent_claimed_complete", "verifying"}),
    "changed": frozenset({"active", "verifying", "agent_claimed_complete"}),
    "agent_claimed_complete": frozenset({"verifying", "changed"}),
    "verifying": frozenset({"passed", "partial", "failed", "unknown", "changed"}),
    "passed": frozenset({"changed", "verifying", "active"}),
    "partial": frozenset({"changed", "verifying", "agent_claimed_complete"}),
    "failed": frozenset({"changed", "verifying", "agent_claimed_complete"}),
    "unknown": frozenset({"changed", "verifying", "agent_claimed_complete"}),
}
MATERIAL_FIELDS = (
    "objective",
    "required",
    "optional",
    "forbidden",
    "required_evidence",
    "constraints",
    "baseline",
    "assigned_agent",
    "occurrence",
)


class TaskLifecycleError(ValueError):
    """Illegal TaskContract status or transition."""


def transition(current: str, dest: str) -> str:
    if current == dest and current == "verifying":
        return dest
    allowed = TRANSITIONS.get(current)
    if not allowed or dest not in allowed:
        raise TaskLifecycleError(f"cannot transition TaskContract {current} → {dest}")
    return dest


def material_fingerprint(contract: dict[str, Any]) -> str:
    import json

    payload = {key: contract.get(key) for key in MATERIAL_FIELDS}
    return json.dumps(payload, sort_keys=True, default=str)


def sync_contract(records: RecordStore, contract: dict[str, Any], body: str) -> dict[str, Any]:
    task_id = str(contract["id"])
    fingerprint = material_fingerprint(contract)
    existing = records.get_task_row(task_id)
    if existing is None:
        return records.upsert_task_contract(
            task_id,
            body,
            version=int(contract.get("version") or 1),
            status=str(contract.get("status") or "active"),
            occurrence=contract.get("occurrence"),
            assigned_agent=contract.get("assigned_agent"),
            fingerprint=fingerprint,
        )
    if existing.get("fingerprint") == fingerprint:
        return existing
    if existing["status"] in {"draft", "changed"}:
        status = existing["status"]
    else:
        status = transition(existing["status"], "changed")
    return records.upsert_task_contract(
        task_id,
        body,
        version=int(existing["version"]) + 1,
        status=status,
        occurrence=contract.get("occurrence") or existing.get("occurrence"),
        assigned_agent=contract.get("assigned_agent") or existing.get("assigned_agent"),
        fingerprint=fingerprint,
        claimed=bool(existing.get("claimed")),
    )


def activate(records: RecordStore, task_id: str) -> dict[str, Any]:
    row = _require(records, task_id)
    row = _set_status(records, row, transition(row["status"], "active"))
    _observe(records, "task.activated", row)
    return row


def claim_complete(
    records: RecordStore,
    claims: ClaimStore,
    task_id: str,
    *,
    actor: str,
) -> dict[str, Any]:
    row = _require(records, task_id)
    dest = transition(row["status"], "agent_claimed_complete")
    claims.upsert(
        statement="COMPLETE",
        asserted_by=actor,
        method="proposed",
        about=[task_id],
    )
    row = _set_status(records, row, dest, claimed=True)
    _observe(records, "claim.created", row, extra={"statement": "COMPLETE", "actor": actor})
    return row


def begin_verify(records: RecordStore, task_id: str) -> dict[str, Any]:
    row = _require(records, task_id)
    dest = transition(row["status"], "verifying")
    return _set_status(records, row, dest)


def finish_verify(records: RecordStore, task_id: str, result: str) -> dict[str, Any]:
    row = _require(records, task_id)
    dest = VERIFY_TO_STATUS.get(result)
    if dest is None:
        raise TaskLifecycleError(f"unknown verify result {result}")
    if row["status"] != "verifying":
        raise TaskLifecycleError("cannot finish verify unless status is verifying")
    return _set_status(records, row, transition(row["status"], dest))


def apply_verify(records: RecordStore, contract: dict[str, Any], body: str, result: str) -> dict[str, Any]:
    row = sync_contract(records, contract, body)
    begin_verify(records, row["id"])
    _observe(records, "verification.started", row)
    row = finish_verify(records, row["id"], result)
    records.append_task_outcome(
        row["id"],
        version=int(row["version"]),
        result=result,
        status=row["status"],
        claimed=bool(row["claimed"]),
        actor=row.get("assigned_agent") or contract.get("assigned_agent"),
    )
    _observe(records, "verification.completed", row, extra={"result": result})
    return row


def _require(records: RecordStore, task_id: str) -> dict[str, Any]:
    row = records.get_task_row(task_id)
    if row is None:
        raise TaskLifecycleError(f"unknown TaskContract {task_id}")
    return row


def _set_status(
    records: RecordStore,
    row: dict[str, Any],
    status: str,
    *,
    claimed: bool | None = None,
) -> dict[str, Any]:
    return records.upsert_task_contract(
        row["id"],
        row["body"],
        version=int(row["version"]),
        status=status,
        occurrence=row.get("occurrence"),
        assigned_agent=row.get("assigned_agent"),
        fingerprint=row.get("fingerprint"),
        claimed=row["claimed"] if claimed is None else claimed,
    )


def _observe(
    records: RecordStore,
    event_type: str,
    row: dict[str, Any],
    extra: dict[str, Any] | None = None,
) -> None:
    """Session timeline observer. Must not raise into TaskContract transitions."""
    try:
        from control_kernel.events import ingest_reported_event, session_id_for

        occurrence = row.get("occurrence")
        body: dict[str, Any] = {
            "type": event_type,
            "occurrence": occurrence,
            "session": session_id_for(occurrence) if occurrence else None,
            "actor": row.get("assigned_agent"),
            "target": row.get("id"),
            "task": row.get("id"),
            "status": row.get("status"),
        }
        if extra:
            body.update(extra)
        ingest_reported_event(records, body)
    except Exception:
        return
