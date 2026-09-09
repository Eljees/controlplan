"""Intent-aware review. Observer of TaskContract + session events.

Classifies changed files as DIRECT / DEPENDENCY / TEST / UNEXPLAINED.
UNEXPLAINED is not OUT OF SCOPE and not malicious.
Never part of authorize(). VERIFIED never means “the file exists.”
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agentctl.decisions import attach_conflicts
from agentctl.drift import attach_drift
from agentctl.incremental import plan_incremental
from agentctl.intent import active_contract, attach_intent, intent_for_path
from agentctl.verify import load_task_contract_from_text
from control_kernel.events import session_id_for
from control_kernel.workspace import Workspace

RELATIONS = ("DIRECT", "DEPENDENCY", "TEST", "UNEXPLAINED")
_MARK = {
    "VERIFIED": "✓",
    "FAILED": "✕",
    "UNKNOWN": "?",
    "VERIFYING": "…",
    "OBSERVED": "○",
    "UNOBSERVED": "·",
}


def is_test_path(path: str | Path) -> bool:
    parts = [part.lower() for part in Path(path).parts]
    name = Path(path).name.lower()
    return (
        "tests" in parts
        or "test" in parts
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name.endswith("_tests.py")
    )


def classify_change(
    path: str,
    *,
    records: Any,
    root: str | Path | None = None,
    changed: list[str] | None = None,
    required: list[str] | None = None,
    task_id: str | None = None,
) -> dict[str, Any]:
    """file → intent + DIRECT/DEPENDENCY/TEST/UNEXPLAINED."""
    intent = intent_for_path(
        path, records=records, root=str(root) if root is not None else None, required=required, task_id=task_id
    )
    relation = _relation_for(
        path,
        intent=intent,
        records=records,
        root=root,
        changed=changed or [path],
        required=required,
        task_id=task_id,
    )
    return {**intent, "relation": relation}


def _relation_for(
    path: str,
    *,
    intent: dict[str, Any],
    records: Any,
    root: str | Path | None,
    changed: list[str],
    required: list[str] | None,
    task_id: str | None,
) -> str:
    if is_test_path(path):
        return "TEST"
    if intent.get("requirements"):
        return "DIRECT"
    root_s = str(root) if root is not None else None
    for other in changed:
        if other == path or is_test_path(other):
            continue
        other_intent = intent_for_path(
            other, records=records, root=root_s, required=required, task_id=task_id
        )
        if not other_intent.get("requirements"):
            continue
        plan = plan_incremental([other], root=root)
        fanout = list(plan.get("call_graph") or []) + list(plan.get("files") or [])
        if any(_same_path(path, item) for item in fanout if item != other):
            return "DEPENDENCY"
    return "UNEXPLAINED"


def _same_path(left: str, right: str) -> bool:
    a = Path(left).as_posix().lstrip("./")
    b = Path(right).as_posix().lstrip("./")
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def app_root(ws: Workspace) -> Path:
    return ws.root.parent if ws.root.name in {".agentcontrol", "ws"} else ws.root


def changed_paths(records: Any, *, session: str | None = None) -> list[str]:
    events = records.list_session_events(
        session=session, types=["artifact.changed"], limit=500, newest=False
    )
    seen: list[str] = []
    for event in events:
        path = (event.get("payload") or {}).get("path") or event.get("target")
        if path and path not in seen:
            seen.append(str(path))
    return seen


def requirement_states(
    ws: Workspace,
    *,
    task: dict[str, Any] | None,
    events: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Live requirement projection. Code-exists is OBSERVED, never VERIFIED."""
    contract = _contract_of(task)
    required = list((contract or {}).get("required") or [])
    if not required:
        return []
    outcome = _last_outcome(ws, str((task or {}).get("id") or ""))
    failed = set((outcome or {}).get("failed") or [])
    unknown = set((outcome or {}).get("unknown") or [])
    verifying = str((task or {}).get("status") or "") == "verifying"
    observed: set[str] = set()
    for event in events or []:
        intent = ((event.get("payload") or {}).get("intent") or {})
        observed.update(str(item) for item in intent.get("requirements") or [])
    rows: list[dict[str, Any]] = []
    for item in required:
        if outcome is not None and item not in failed and item not in unknown:
            state = "VERIFIED"
        elif item in failed:
            state = "FAILED"
        elif item in unknown:
            state = "UNKNOWN"
        elif verifying:
            state = "VERIFYING"
        elif item in observed:
            state = "OBSERVED"
        else:
            state = "UNOBSERVED"
        rows.append(
            {
                "statement": item,
                "state": state,
                "mark": _MARK[state],
            }
        )
    return rows


def build_review(
    ws: Workspace,
    *,
    task_id: str | None = None,
    session: str | None = None,
) -> dict[str, Any]:
    """Intent-aware review of this task's changed files. Does not authorize()."""
    task = _resolve_task(ws, task_id)
    contract = _contract_of(task)
    occurrence = (task or {}).get("occurrence") or (contract or {}).get("occurrence")
    resolved_session = session or session_id_for(occurrence)
    paths = changed_paths(ws.records, session=resolved_session)
    root = app_root(ws)
    required = list((contract or {}).get("required") or [])
    tid = (task or {}).get("id") or task_id
    files: list[dict[str, Any]] = []
    for path in paths:
        files.append(
            classify_change(
                path,
                records=ws.records,
                root=root,
                changed=paths,
                required=required or None,
                task_id=tid,
            )
        )
    grouped = {name: [row for row in files if row["relation"] == name] for name in RELATIONS}
    events = (
        ws.records.list_session_events(session=resolved_session, types=["artifact.changed"], limit=200)
        if resolved_session
        else []
    )
    events = [attach_intent(event, records=ws.records, root=str(root)) for event in events]
    return {
        "task": tid,
        "objective": (contract or {}).get("objective") or "",
        "session": resolved_session,
        "files": files,
        "grouped": grouped,
        "requirements": requirement_states(ws, task=task, events=events),
        "unexplained": grouped["UNEXPLAINED"],
    }


def render_review(bundle: dict[str, Any]) -> str:
    lines = [
        f"REVIEW — {bundle.get('task') or '-'}",
        str(bundle.get("objective") or "").strip(),
        "",
    ]
    grouped = bundle.get("grouped") or {}
    for relation in RELATIONS:
        rows = grouped.get(relation) or []
        if not rows:
            continue
        lines.append(relation)
        lines.append("─" * len(relation))
        for row in rows:
            lines.append(str(row.get("path") or "-"))
            reqs = [str(item) for item in row.get("requirements") or []]
            workflows = [str(item) for item in row.get("workflows") or []]
            if reqs:
                lines.append("  REQ: " + ", ".join(reqs))
            if workflows:
                lines.append("  workflow: " + ", ".join(workflows))
            if row.get("risk"):
                lines.append(f"  risk: {row['risk']}")
            if relation == "UNEXPLAINED":
                lines.append(
                    "  No TaskContract requirement, resolved dependency, "
                    "test relationship, or finding currently explains this edit."
                )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def attach_relation(
    event: dict[str, Any],
    *,
    records: Any,
    root: str | Path | None,
    changed: list[str] | None = None,
) -> dict[str, Any]:
    if event.get("type") != "artifact.changed":
        return event
    event = attach_intent(event, records=records, root=str(root) if root is not None else None)
    payload = dict(event.get("payload") or {})
    intent = dict(payload.get("intent") or {})
    path = payload.get("path") or event.get("target")
    if path and not intent.get("relation"):
        classified = classify_change(
            str(path), records=records, root=root, changed=changed or [str(path)]
        )
        intent["relation"] = classified["relation"]
        payload["intent"] = intent
    event = attach_conflicts({**event, "payload": payload}, records=records)
    return attach_drift(event, records=records, root=str(root) if root is not None else None)


def _resolve_task(ws: Workspace, task_id: str | None) -> dict[str, Any] | None:
    if task_id:
        tid = task_id if ":" in task_id else f"task:{task_id}"
        return ws.records.get_task_row(tid) or ws.records.get_task_row(task_id)
    return ws.records.latest_task_row()


def _contract_of(task: dict[str, Any] | None) -> dict[str, Any] | None:
    if not task or not task.get("body"):
        return None
    try:
        return load_task_contract_from_text(str(task["body"]))
    except Exception:
        return None


def _last_outcome(ws: Workspace, task_id: str) -> dict[str, Any] | None:
    raw = ws.records.get_runtime("last_verify")
    if not raw:
        return None
    try:
        outcome = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(outcome, dict):
        return None
    stored = str(outcome.get("task") or "")
    if task_id and stored and stored != task_id:
        return None
    return outcome
