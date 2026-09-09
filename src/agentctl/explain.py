"""Requirement and file inspect. Observer of sqlite — not authorize().

This is the query a Control Plan requirement-click will reuse. CLI first.
"""

from __future__ import annotations

from typing import Any

from agentctl.review import (
    _resolve_task,
    app_root,
    build_review,
    changed_paths,
    classify_change,
)
from control_kernel.workspace import Workspace


def explain_requirement(
    ws: Workspace,
    statement: str,
    *,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Join one required item to files, tests, findings, agent, and actions."""
    review = build_review(ws, task_id=task_id)
    needle = _match_requirement(statement, [row["statement"] for row in review.get("requirements") or []])
    if needle is None:
        needle = statement.strip()
    status = "UNOBSERVED"
    for row in review.get("requirements") or []:
        if row["statement"] == needle:
            status = str(row.get("state") or "UNOBSERVED")
            break
    files = [
        str(row.get("path"))
        for row in review.get("files") or []
        if needle in (row.get("requirements") or [])
    ]
    session = review.get("session")
    tests = _tests_for(ws, session, needle)
    findings = _findings_for(ws, needle, files)
    actions = _actions_for(ws, session, files)
    agent = _agent(ws, session, review.get("task"))
    return {
        "requirement": needle,
        "status": status,
        "task": review.get("task"),
        "objective": review.get("objective"),
        "session": session,
        "agent": agent,
        "files": files,
        "tests": tests,
        "findings": findings,
        "actions": actions,
    }


def explain_file(
    ws: Workspace,
    path: str,
    *,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Why this file changed this session. Same model as diff --task."""
    review = build_review(ws, task_id=task_id)
    classified = None
    for row in review.get("files") or []:
        if str(row.get("path")) == path:
            classified = row
            break
    if classified is None:
        task = _resolve_task(ws, task_id)
        classified = classify_change(
            path,
            records=ws.records,
            root=app_root(ws),
            changed=changed_paths(ws.records, session=review.get("session")),
            task_id=(task or {}).get("id") or task_id,
        )
    session = review.get("session")
    return {
        "path": path,
        "task": review.get("task"),
        "objective": review.get("objective"),
        "agent": _agent(ws, session, review.get("task")),
        "requirements": list(classified.get("requirements") or []),
        "workflows": list(classified.get("workflows") or []),
        "risk": classified.get("risk"),
        "relation": classified.get("relation"),
        "actions": _actions_for(ws, session, [path]),
    }


def render_requirement(bundle: dict[str, Any]) -> str:
    findings = bundle.get("findings") or []
    finding_lines = [
        f"{row.get('severity') or ''} {row.get('id') or ''} {row.get('observed') or row.get('expected') or ''}".strip()
        for row in findings
    ] or ["(none)"]
    tests = bundle.get("tests") or []
    files = bundle.get("files") or []
    actions = bundle.get("actions") or []
    action_lines = [
        f"{row.get('decision') or '-'} {row.get('tool') or ''} {row.get('target') or ''}".strip()
        for row in actions
    ] or ["(none)"]
    return (
        "REQUIREMENT\n"
        f"{bundle.get('requirement') or '-'}\n"
        "\n"
        "STATUS\n"
        f"{bundle.get('status') or 'UNOBSERVED'}\n"
        "\n"
        "Task\n"
        f"{bundle.get('task') or '-'}\n"
        f"{bundle.get('objective') or ''}\n"
        "\n"
        "Agent\n"
        f"{bundle.get('agent') or '-'}\n"
        "\n"
        "Changes this session\n"
        + ("\n".join(files) if files else "(none)")
        + "\n\n"
        "Tests\n"
        + ("\n".join(tests) if tests else "(none)")
        + "\n\n"
        "Findings\n"
        + "\n".join(finding_lines)
        + "\n\n"
        "Actions\n"
        + "\n".join(action_lines)
        + "\n"
    )


def render_file(bundle: dict[str, Any]) -> str:
    reqs = [str(item) for item in bundle.get("requirements") or []]
    workflows = [str(item) for item in bundle.get("workflows") or []]
    actions = bundle.get("actions") or []
    action = actions[0] if actions else {}
    lines = [
        "WHY THIS FILE CHANGED",
        str(bundle.get("path") or "-"),
        "",
        "Task",
        str(bundle.get("task") or "-"),
        str(bundle.get("objective") or ""),
        "",
        "Requirements affected",
        ("REQ: " + ", ".join(reqs)) if reqs else "(none)",
        "",
        "Workflows affected",
        ", ".join(workflows) if workflows else "(none)",
        "",
        "Relation",
        str(bundle.get("relation") or "UNEXPLAINED"),
        "",
        "Risk",
        str(bundle.get("risk") or "standard"),
        "",
        "Agent",
        str(bundle.get("agent") or "-"),
        "",
        "Authority",
        f"{action.get('tool') or '-'} → {action.get('decision') or '-'}" if action else "(none)",
        "",
    ]
    return "\n".join(lines)


def _match_requirement(statement: str, required: list[str]) -> str | None:
    text = statement.strip().lower()
    for item in required:
        if item.lower() == text:
            return item
    for item in required:
        if text in item.lower() or item.lower() in text:
            return item
    return None


def _tests_for(ws: Workspace, session: str | None, requirement: str) -> list[str]:
    if not session:
        return []
    events = ws.records.list_session_events(session=session, types=["test.completed"], limit=200)
    tokens = [part for part in requirement.lower().replace("-", " ").split() if len(part) > 3]
    names: list[str] = []
    for event in events:
        payload = event.get("payload") or {}
        name = str(payload.get("name") or event.get("target") or "")
        lowered = name.lower()
        if name and (not tokens or any(token in lowered for token in tokens)):
            if name not in names:
                names.append(name)
    return names


def _findings_for(ws: Workspace, requirement: str, files: list[str]) -> list[dict[str, Any]]:
    needle = requirement.lower()
    file_set = set(files)
    hits: list[dict[str, Any]] = []
    for finding in ws.records.list_findings():
        blob = " ".join(
            str(finding.get(key) or "") for key in ("expected", "observed", "category", "path", "id")
        ).lower()
        path = str(finding.get("path") or "")
        if needle in blob or path in file_set:
            hits.append(finding)
    return hits


def _actions_for(ws: Workspace, session: str | None, files: list[str]) -> list[dict[str, str]]:
    if not session:
        return []
    events = ws.records.list_session_events(
        session=session, types=["authorization.decided"], limit=200
    )
    wanted = set(files)
    actions: list[dict[str, str]] = []
    for event in events:
        payload = event.get("payload") or {}
        target = str(event.get("target") or payload.get("path") or "")
        if wanted and target not in wanted:
            continue
        actions.append(
            {
                "decision": str(payload.get("decision") or "").upper(),
                "tool": str(event.get("tool") or ""),
                "target": target,
            }
        )
    return actions


def _agent(ws: Workspace, session: str | None, task_id: str | None) -> str | None:
    if task_id:
        row = ws.records.get_task_row(str(task_id))
        if row and row.get("assigned_agent"):
            return str(row["assigned_agent"])
    if session:
        row = ws.records.get_session(session)
        if row and row.get("actor"):
            return str(row["actor"])
        events = ws.records.list_session_events(session=session, limit=20, newest=True)
        for event in events:
            if event.get("actor"):
                return str(event["actor"])
    return None
