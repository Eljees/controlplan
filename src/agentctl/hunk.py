"""Cursor hunk annotations. REQ / risk / Accept-Reject on Apply.

Does not replace Cursor's Apply UI with a second diff viewer.
Observer of classify_change + drift + DEC conflicts. Never authorize().
"""

from __future__ import annotations

from typing import Any

from agentctl.decisions import conflicts_for
from agentctl.drift import drift_for_path
from agentctl.review import classify_change

_IN_SCOPE = frozenset({"DIRECT", "DEPENDENCY", "TEST"})


def annotate_path(
    path: str,
    *,
    records: Any,
    root: str | None = None,
    changed: list[str] | None = None,
) -> dict[str, Any]:
    """Intent + recommended Accept/Reject for one write. Does not authorize."""
    row = classify_change(path, records=records, root=root, changed=changed)
    relation = str(row.get("relation") or "UNEXPLAINED")
    drift = drift_for_path(
        path,
        intent=row,
        records=records,
        relation=relation,
        root=root,
    )
    conflicts = conflicts_for(row, records.list_design_decisions(status="active"))
    if drift or conflicts:
        action = "reject"
    elif relation not in _IN_SCOPE:
        action = "confirm"
    else:
        action = "accept"
    return {
        "path": path,
        "relation": relation,
        "requirements": list(row.get("requirements") or []),
        "workflows": list(row.get("workflows") or []),
        "risk": row.get("risk"),
        "drift": drift,
        "conflicts": conflicts,
        "action": action,
        "apply": "cursor",
    }


def render_hunk(note: dict[str, Any]) -> str:
    """Text for Cursor Apply / CodeLens. Tells the human to use native Accept/Reject."""
    lines = [f"hunk {note.get('path') or '-'}", f"relation: {note.get('relation') or '-'}"]
    reqs = [str(item) for item in note.get("requirements") or []]
    workflows = [str(item) for item in note.get("workflows") or []]
    if reqs:
        lines.append("REQ: " + ", ".join(reqs))
    if workflows:
        lines.append("workflow: " + ", ".join(workflows))
    if note.get("risk"):
        lines.append(f"risk: {note['risk']}")
    if note.get("drift"):
        lines.append("TASK DRIFT")
        if (note.get("drift") or {}).get("confirm"):
            lines.append("CONFIRM")
    for hit in note.get("conflicts") or []:
        lines.append(f"CONFLICT: {hit.get('id') or ''} — {hit.get('statement') or ''}".strip())
    action = str(note.get("action") or "confirm")
    if action == "reject":
        lines.append("recommended: Reject (Cursor Apply)")
    elif action == "accept":
        lines.append("recommended: Accept (Cursor Apply)")
    else:
        lines.append("recommended: Confirm, then Accept or Reject (Cursor Apply)")
    lines.append("Do not open a second diff viewer.")
    return "\n".join(lines)
