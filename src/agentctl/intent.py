"""Intent on a file change. Observer of TaskContract + plan_incremental.

Never part of authorize(). A write is labeled with the active task's
requirements that this path actually maps to, plus workflow and risk.
"""

from __future__ import annotations

from typing import Any

from agentctl.incremental import plan_incremental
from agentctl.verify import CRITICAL, load_task_contract_from_text

_RISK_CRITICAL = "critical"
_RISK_STANDARD = "standard"


def intent_for_path(
    path: str,
    *,
    records: Any = None,
    root: str | None = None,
    required: list[str] | None = None,
    task_id: str | None = None,
) -> dict[str, Any]:
    """file → workflow → intersecting TaskContract requirements → risk."""
    task = task_id
    task_required = list(required or [])
    if records is not None and not task_required:
        contract = active_contract(records)
        if contract:
            task = task or contract.get("id")
            task_required = list(contract.get("required") or [])
    plan = plan_incremental([path], root=root)
    if task_required:
        wanted = set(task_required)
        requirements = [item for item in plan["requirements"] if item in wanted]
    else:
        requirements = list(plan["requirements"])
    critical = [
        item
        for item in requirements
        if item in CRITICAL or any(marker in item.lower() for marker in CRITICAL)
    ]
    return {
        "task": task,
        "path": str(path),
        "workflows": list(plan["workflows"]),
        "requirements": requirements,
        "critical": critical,
        "risk": _RISK_CRITICAL if critical else _RISK_STANDARD,
        "components": list(plan["components"]),
    }


def active_contract(records: Any) -> dict[str, Any] | None:
    row = records.latest_task_row() if records is not None else None
    if not row or not row.get("body"):
        return None
    try:
        return load_task_contract_from_text(str(row["body"]))
    except Exception:
        return None


def attach_intent(
    event: dict[str, Any],
    *,
    records: Any,
    root: str | None = None,
) -> dict[str, Any]:
    """Copy an event with intent filled in. Does not write sqlite. Does not authorize."""
    if event.get("type") != "artifact.changed":
        return event
    payload = dict(event.get("payload") or {})
    if payload.get("intent"):
        return event if event.get("payload") is payload else {**event, "payload": payload}
    path = payload.get("path") or event.get("target")
    if not path:
        return event
    payload["intent"] = intent_for_path(str(path), records=records, root=root)
    return {**event, "payload": payload}


def annotate_reported_event(
    payload: dict[str, Any],
    *,
    records: Any,
    root: str | None = None,
) -> dict[str, Any]:
    """Attach intent onto an inbound artifact.changed report before sqlite write."""
    if str(payload.get("type") or "") != "artifact.changed":
        return payload
    if payload.get("intent"):
        return payload
    path = payload.get("path") or payload.get("target")
    if not path:
        return payload
    try:
        annotated = {
            **payload,
            "intent": intent_for_path(str(path), records=records, root=root),
        }
    except Exception:
        return payload
    try:
        from agentctl.decisions import annotate_reported_conflicts

        annotated = annotate_reported_conflicts(annotated, records=records)
    except Exception:
        pass
    try:
        from agentctl.drift import annotate_reported_drift

        return annotate_reported_drift(annotated, records=records, root=root)
    except Exception:
        return annotated
