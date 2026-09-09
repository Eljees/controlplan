"""Handoff package. Markdown an agent can ingest from sqlite.

Task status, changed files, unresolved requirements, DECs, authority, last seq.
Observer only. Never part of authorize().
"""

from __future__ import annotations

from typing import Any

from agentctl.review import build_review
from agentctl.watch import snapshot
from control_kernel.workspace import Workspace

_DONE = frozenset({"VERIFIED"})


def build_handoff(
    ws: Workspace,
    *,
    task: str | None = None,
    session: str | None = None,
) -> dict[str, Any]:
    """Assemble a handoff from watch + review + design_decisions. Does not authorize."""
    snap = snapshot(ws, session=session, task=task, limit=50)
    review = build_review(ws, task_id=task or None, session=session)
    task_id = snap.get("task") if snap.get("task") not in {None, "-"} else review.get("task")
    reqs = list(snap.get("requirements") or review.get("requirements") or [])
    unresolved = [row for row in reqs if str(row.get("state") or "") not in _DONE]
    files = [str(row.get("path")) for row in review.get("files") or [] if row.get("path")]
    decisions = ws.records.list_design_decisions(
        task=str(task_id) if task_id and str(task_id) != "-" else None
    ) or ws.records.list_design_decisions()
    return {
        "task": task_id or "-",
        "objective": snap.get("objective") or review.get("objective") or "",
        "status": (ws.records.get_task_row(str(task_id)) or {}).get("status") if task_id and str(task_id) != "-" else None,
        "session": snap.get("session") or review.get("session") or "-",
        "changed_files": files,
        "unresolved": unresolved,
        "requirements": reqs,
        "decisions": [
            {
                "id": row.get("id"),
                "statement": row.get("statement"),
                "why": row.get("why"),
                "status": row.get("status"),
            }
            for row in decisions
            if str(row.get("status") or "active") == "active"
        ],
        "authority": snap.get("authority") or [],
        "last_seq": snap.get("last_seq") or 0,
        "agent": snap.get("agent") or "-",
    }


def render_handoff(bundle: dict[str, Any]) -> str:
    """Markdown an incoming agent can ingest. Not a chat transcript."""
    unresolved = bundle.get("unresolved") or []
    files = bundle.get("changed_files") or []
    decisions = bundle.get("decisions") or []
    authority = bundle.get("authority") or []
    req_lines = [
        f"- {row.get('statement')} ({row.get('state')})" for row in unresolved
    ] or ["- (none)"]
    file_lines = [f"- {path}" for path in files] or ["- (none)"]
    dec_lines = [
        f"- {row.get('id')}: {row.get('statement')}" for row in decisions
    ] or ["- (none)"]
    auth_lines = [
        f"- {row.get('tool')} {row.get('mark')} {row.get('scope') or ''}".rstrip()
        for row in authority
    ] or ["- (none)"]
    lines = [
        "# Control Plan handoff",
        "",
        f"**Task** {bundle.get('task') or '-'}",
        f"**Status** {bundle.get('status') or '-'}",
        f"**Objective** {bundle.get('objective') or '-'}",
        f"**Agent** {bundle.get('agent') or '-'}",
        f"**Session** {bundle.get('session') or '-'}",
        f"**Last seq** {bundle.get('last_seq') or 0}",
        "",
        "## Unresolved requirements",
        *req_lines,
        "",
        "## Changed files",
        *file_lines,
        "",
        "## Design decisions",
        *dec_lines,
        "",
        "## Authority",
        *auth_lines,
        "",
        "Ingest this package. Do not treat a chat log as canonical history.",
        "",
    ]
    return "\n".join(lines)
