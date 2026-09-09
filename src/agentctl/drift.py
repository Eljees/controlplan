"""Task-scoped drift. Observer of the active TaskContract vs a write.

A write whose workflows/files do not join the active task is TASK DRIFT on
watch. CONFIRM here is an intervention label — not authorize() CONFIRM, not
process-kill. Never part of authorize(). Not reconcile (contract-vs-AST).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agentctl.incremental import WORKFLOW_REQUIREMENTS
from agentctl.intent import active_contract, intent_for_path

_IN_SCOPE = frozenset({"DIRECT", "DEPENDENCY", "TEST"})


def _is_test_path(path: str | Path) -> bool:
    parts = [part.lower() for part in Path(path).parts]
    name = Path(path).name.lower()
    return (
        "tests" in parts
        or "test" in parts
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name.endswith("_tests.py")
    )


def task_workflows(required: list[str]) -> list[str]:
    """Workflows implied by the task's required items. Not file-path globbing."""
    wanted = set(required)
    found = [
        workflow
        for workflow, phrases in WORKFLOW_REQUIREMENTS.items()
        if wanted.intersection(phrases)
    ]
    return sorted(found)


def drift_for_path(
    path: str,
    *,
    intent: dict[str, Any] | None = None,
    records: Any = None,
    relation: str | None = None,
    root: str | None = None,
) -> dict[str, Any] | None:
    """Return a drift hit if this write is outside the active task."""
    contract = active_contract(records) if records is not None else None
    if not contract:
        return None
    required = [str(item) for item in contract.get("required") or []]
    if not required:
        return None
    if _is_test_path(path):
        return None
    payload = dict(intent or {})
    if not payload and records is not None:
        payload = intent_for_path(str(path), records=records, root=root)
    rel = relation or payload.get("relation")
    if rel in _IN_SCOPE:
        return None
    if payload.get("requirements"):
        return None
    write_wf = {str(item) for item in payload.get("workflows") or []}
    bound = set(task_workflows(required))
    if write_wf and bound and write_wf.intersection(bound):
        return None
    return {
        "task": contract.get("id"),
        "reason": "outside_task",
        "workflows": sorted(write_wf),
        "task_workflows": sorted(bound),
        "confirm": True,
    }


def attach_drift(event: dict[str, Any], *, records: Any, root: str | None = None) -> dict[str, Any]:
    """Copy an artifact.changed event with drift filled. Does not authorize."""
    if event.get("type") != "artifact.changed":
        return event
    payload = dict(event.get("payload") or {})
    if payload.get("drift"):
        return event if event.get("payload") is payload else {**event, "payload": payload}
    path = payload.get("path") or event.get("target")
    if not path:
        return event
    intent = payload.get("intent") or {}
    hit = drift_for_path(
        str(path),
        intent=intent,
        records=records,
        relation=intent.get("relation"),
        root=root,
    )
    if not hit:
        return event
    payload["drift"] = hit
    return {**event, "payload": payload}


def annotate_reported_drift(payload: dict[str, Any], *, records: Any, root: str | None = None) -> dict[str, Any]:
    """Attach drift onto an inbound artifact.changed report before sqlite write."""
    if str(payload.get("type") or "") != "artifact.changed":
        return payload
    if payload.get("drift"):
        return payload
    path = payload.get("path") or payload.get("target")
    if not path:
        return payload
    hit = drift_for_path(
        str(path),
        intent=payload.get("intent"),
        records=records,
        relation=(payload.get("intent") or {}).get("relation"),
        root=root,
    )
    if not hit:
        return payload
    return {**payload, "drift": hit}
