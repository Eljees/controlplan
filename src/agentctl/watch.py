"""Live session view. Observer of records.sqlite — never part of authorize()."""

from __future__ import annotations

import json
import time
from typing import Any

from agentctl.review import (
    app_root,
    attach_relation,
    changed_paths,
    requirement_states,
)
from agentctl.verify import load_task_contract_from_text
from control_kernel.catalog import list_grants
from control_kernel.events import session_id_for
from control_kernel.workspace import Workspace

LIVE_TYPES = (
    "authorization.decided",
    "confirmation.requested",
    "tool.completed",
    "test.completed",
    "artifact.changed",
    "finding.created",
    "finding.resolved",
    "verification.completed",
    "claim.created",
)


def snapshot(
    ws: Workspace,
    *,
    session: str | None = None,
    task: str | None = None,
    why: bool = False,
    changes: bool = False,
    findings_only: bool = False,
    limit: int = 20,
) -> dict[str, Any]:
    """Read-only view of the latest session. Does not call authorize()."""
    task_row = _task_row(ws, task)
    resolved = _resolve_session(session, ws.records.latest_session_id())
    if task_row and not session:
        occ = task_row.get("occurrence")
        if occ:
            resolved = session_id_for(occ)
    types = _filter_types(why=why, changes=changes, findings_only=findings_only)
    events = (
        ws.records.list_session_events(session=resolved, types=types, limit=limit, newest=True)
        if resolved
        else []
    )
    root = app_root(ws)
    paths = changed_paths(ws.records, session=resolved)
    events = [
        attach_relation(event, records=ws.records, root=root, changed=paths) for event in events
    ]
    actor = _actor(ws, resolved, events)
    task_row = task_row or _task(ws, events)
    policy = ws.sync_policy()
    findings = ws.records.list_findings()
    reqs = requirement_states(ws, task=task_row, events=events)
    return {
        "agent": actor or "-",
        "session": resolved or "-",
        "task": (task_row or {}).get("id") or "-",
        "objective": _objective(task_row),
        "assurance": _assurance(events),
        "policy": {
            "version": policy.get("desired_policy_version") or policy.get("runtime_policy_version"),
            "status": policy.get("status") or "UNKNOWN",
        },
        "authority": _authority(ws, actor),
        "task_progress": _task_progress(ws, task_row, events, findings, reqs),
        "requirements": reqs,
        "current_activity": _current_activity(events),
        "last_decision": _last_decision(events),
        "live": events,
        "pending": _pending(events),
        "findings": findings,
        "last_seq": events[-1]["seq"] if events else 0,
        "why": why,
        "changes": changes,
        "findings_only": findings_only,
    }


def render_text(snap: dict[str, Any]) -> str:
    policy = snap.get("policy") or {}
    progress = snap.get("task_progress") or {}
    lines = [
        "AGENT CONTROL — LIVE",
        "",
        f"Agent          {snap.get('agent') or '-'}",
        f"Session        {snap.get('session') or '-'}",
        f"Task           {snap.get('task') or '-'}",
        f"Assurance      {snap.get('assurance') or 'local_trusted'}",
        f"Policy         v{policy.get('version') or '-'} {policy.get('status') or '-'}",
        "",
        "AUTHORITY",
    ]
    authority = snap.get("authority") or []
    if authority:
        width = max(len(row["tool"]) for row in authority)
        for row in authority:
            mark = row.get("mark") or "✕"
            scope = row.get("scope") or ""
            suffix = f" {scope}" if scope and mark != "✕" else ""
            lines.append(f"{row['tool']:<{width}}  {mark}{suffix}")
    else:
        lines.append("(none)")
    verified = int(progress.get("verified") or 0)
    total = int(progress.get("requirements") or 0)
    lines.extend(["", "TASK"])
    if snap.get("objective"):
        lines.append(str(snap["objective"]))
    lines.append(f"{verified} / {total} VERIFIED" if total else f"Requirements   {total}")
    reqs = snap.get("requirements") or []
    if reqs:
        for row in reqs:
            lines.append(f"{row.get('mark') or '·'} {row.get('statement') or ''}".rstrip())
    else:
        lines.extend(
            [
                f"Observed       {progress.get('observed', 0)}",
                f"Verified       {progress.get('verified', 0)}",
                f"Unknown        {progress.get('unknown', 0)}",
            ]
        )
    activity = snap.get("current_activity")
    if activity:
        lines.extend(["", "Current activity", f"Editing {activity}"])
    last = snap.get("last_decision")
    if last:
        lines.extend(
            [
                "",
                "Last decision",
                f"{last.get('decision') or '-'} {last.get('tool') or ''}".rstrip(),
            ]
        )
    lines.extend(["", "LIVE"])
    live_lines = render_live_lines(
        snap.get("live") or [],
        why=bool(snap.get("why")),
        changes=bool(snap.get("changes")),
        findings_only=bool(snap.get("findings_only")),
    )
    lines.append(live_lines.rstrip("\n") if live_lines.strip() else "(none)")
    pending = snap.get("pending") or []
    if pending:
        lines.extend(["", "PENDING CONFIRM"])
        for row in pending:
            lines.append(
                f"{_clock(row.get('at'))} {row.get('tool') or '-'}  {row.get('target') or '-'}"
            )
    findings = snap.get("findings") or []
    if findings:
        lines.extend(["", "FINDING"])
        for finding in findings:
            lines.append(f"{finding.get('severity') or 'INFO'}")
            lines.append(finding.get("observed") or finding.get("expected") or finding.get("id") or "")
    return "\n".join(lines) + "\n"


def render_live_lines(
    events: list[dict[str, Any]],
    *,
    why: bool = False,
    changes: bool = False,
    findings_only: bool = False,
) -> str:
    lines: list[str] = []
    for event in events:
        line = _live_line(event, why=why, changes=changes, findings_only=findings_only)
        if line:
            lines.append(line)
    return ("\n".join(lines) + "\n") if lines else ""


def run_watch(
    ws: Workspace,
    *,
    session: str | None = None,
    task: str | None = None,
    why: bool = False,
    changes: bool = False,
    findings: bool = False,
    follow: bool = False,
    fmt: str = "text",
    limit: int = 20,
    poll: float = 0.5,
) -> int:
    snap = snapshot(
        ws,
        session=session,
        task=task,
        why=why,
        changes=changes,
        findings_only=findings,
        limit=limit,
    )
    if fmt == "json":
        print(json.dumps(snap, indent=2, default=str))
    else:
        print(render_text(snap), end="")
    if not follow:
        return 0
    pinned = snap["session"] if snap.get("session") not in {None, "-"} else None
    after = int(snap.get("last_seq") or 0)
    types = _filter_types(why=why, changes=changes, findings_only=findings)
    try:
        while True:
            time.sleep(poll)
            if pinned is None:
                pinned = ws.records.latest_session_id()
                if pinned is None:
                    continue
            events = ws.records.list_session_events(
                session=pinned, after_seq=after, types=types, limit=100
            )
            events = [
                attach_relation(
                    event,
                    records=ws.records,
                    root=app_root(ws),
                    changed=changed_paths(ws.records, session=pinned),
                )
                for event in events
            ]
            if not events:
                continue
            after = int(events[-1]["seq"])
            if fmt == "json":
                for event in events:
                    print(json.dumps(event, default=str))
            else:
                print(
                    render_live_lines(
                        events, why=why, changes=changes, findings_only=findings
                    ),
                    end="",
                )
    except KeyboardInterrupt:
        return 0


def _resolve_session(explicit: str | None, latest: str | None) -> str | None:
    if explicit:
        return session_id_for(explicit, explicit if str(explicit).startswith("session:") else None)
    return latest


def _filter_types(*, why: bool, changes: bool, findings_only: bool) -> list[str] | None:
    if findings_only:
        return ["finding.created", "finding.resolved"]
    if changes:
        return ["artifact.changed"]
    if why:
        return ["authorization.decided", "confirmation.requested"]
    return list(LIVE_TYPES)


def _actor(ws: Workspace, session: str | None, events: list[dict[str, Any]]) -> str | None:
    if session:
        row = ws.records.get_session(session)
        if row and row.get("actor"):
            return str(row["actor"])
    for event in reversed(events):
        if event.get("actor"):
            return str(event["actor"])
    return None


def _task(ws: Workspace, events: list[dict[str, Any]]) -> dict[str, Any] | None:
    for event in reversed(events):
        payload = event.get("payload") or {}
        task_id = payload.get("task") or payload.get("task_id")
        if task_id:
            return ws.records.get_task_row(str(task_id)) or {"id": str(task_id)}
        if event.get("type") == "task.activated" and event.get("target"):
            return ws.records.get_task_row(str(event["target"])) or {"id": str(event["target"])}
    return ws.records.latest_task_row()


def _assurance(events: list[dict[str, Any]]) -> str:
    for event in reversed(events):
        payload = event.get("payload") or {}
        value = payload.get("assurance")
        if value:
            return str(value)
    return "local_trusted"


def _authority(ws: Workspace, actor: str | None) -> list[dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for grant in list_grants(ws.entities):
        if actor and grant.get("principal") != actor:
            continue
        status = grant.get("grant_status") or "none"
        if status not in {"active", "confirm"}:
            continue
        mark = "confirm" if status == "confirm" or grant.get("must_confirm") else "✓"
        scope = grant.get("scope") or []
        if isinstance(scope, list):
            scope_s = " ".join(str(item) for item in scope if item)
        else:
            scope_s = str(scope)
        for tool in grant.get("tools") or []:
            rows[str(tool)] = {"tool": str(tool), "mark": mark, "scope": scope_s, "status": status}
    return sorted(rows.values(), key=lambda row: row["tool"])


def _task_row(ws: Workspace, task_id: str | None) -> dict[str, Any] | None:
    if not task_id:
        return None
    tid = task_id if ":" in task_id else f"task:{task_id}"
    return ws.records.get_task_row(tid) or ws.records.get_task_row(task_id)


def _objective(task: dict[str, Any] | None) -> str:
    if not task or not task.get("body"):
        return ""
    try:
        return str(load_task_contract_from_text(str(task["body"])).get("objective") or "")
    except Exception:
        return ""


def _current_activity(events: list[dict[str, Any]]) -> str | None:
    for event in events:
        if event.get("type") == "artifact.changed":
            path = (event.get("payload") or {}).get("path") or event.get("target")
            if path:
                return str(path)
    return None


def _last_decision(events: list[dict[str, Any]]) -> dict[str, str] | None:
    for event in events:
        if event.get("type") != "authorization.decided":
            continue
        payload = event.get("payload") or {}
        return {
            "decision": str(payload.get("decision") or "").upper(),
            "tool": str(event.get("tool") or ""),
            "target": str(event.get("target") or payload.get("path") or ""),
        }
    return None


def _task_progress(
    ws: Workspace,
    task: dict[str, Any] | None,
    events: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    reqs: list[dict[str, Any]] | None = None,
) -> dict[str, int]:
    if reqs:
        verified = sum(1 for row in reqs if row.get("state") == "VERIFIED")
        failed = sum(1 for row in reqs if row.get("state") == "FAILED")
        unknown = sum(1 for row in reqs if row.get("state") in {"UNKNOWN", "UNOBSERVED"})
        observed = sum(1 for row in reqs if row.get("state") not in {"UNOBSERVED"})
        return {
            "requirements": len(reqs),
            "observed": observed,
            "verified": verified,
            "unknown": unknown,
            "failed": failed,
        }
    task_id = (task or {}).get("id")
    requirements = ws.records.list_requirements(task_id) if task_id else []
    total = len(requirements)
    verified = 0
    failed = 0
    for event in events:
        payload = event.get("payload") or {}
        if event.get("type") == "verification.completed":
            result = str(payload.get("result") or "").upper()
            if result == "PASS":
                verified += 1
            elif result in {"FAIL", "PARTIAL"}:
                failed += 1
        if event.get("type") == "test.completed":
            code = payload.get("exit_code")
            if code == 0:
                verified += 1
            elif code not in (None, 0):
                failed += 1
    observed = min(total, verified + failed + len(findings)) if total else verified + failed + len(findings)
    if total:
        unknown = max(0, total - observed)
    else:
        unknown = 0
        total = observed
    return {
        "requirements": total,
        "observed": observed,
        "verified": verified,
        "unknown": unknown,
    }


def _pending(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    pending: dict[tuple[str, str], dict[str, Any]] = {}
    for event in events:
        tool = str(event.get("tool") or "")
        target = str(event.get("target") or "")
        key = (tool, target)
        if event.get("type") == "confirmation.requested":
            pending[key] = event
            continue
        payload = event.get("payload") or {}
        decision = str(payload.get("decision") or "").upper()
        if event.get("type") == "authorization.decided" and decision in {"ALLOW", "DENY"}:
            pending.pop(key, None)
        if event.get("type") == "tool.completed":
            pending.pop(key, None)
    return list(pending.values())


def _live_line(
    event: dict[str, Any],
    *,
    why: bool,
    changes: bool,
    findings_only: bool,
) -> str | None:
    kind = event.get("type")
    payload = event.get("payload") or {}
    clock = _clock(event.get("at"))
    tool = event.get("tool") or "-"
    target = event.get("target") or payload.get("path") or "-"
    if findings_only and kind not in {"finding.created", "finding.resolved"}:
        return None
    if changes and kind != "artifact.changed":
        return None
    if kind == "authorization.decided":
        decision = str(payload.get("decision") or "").upper()
        line = f"{clock} {tool:<12} {str(target):<24} {decision}"
        if why and decision in {"DENY", "CONFIRM"}:
            reason = payload.get("denied_reason") or "capability not granted"
            line += f"\n            why: {reason}"
        return line
    if kind == "confirmation.requested":
        return f"{clock} {tool:<12} {str(target):<24} CONFIRM"
    if kind == "tool.completed":
        code = payload.get("exit_code")
        if code not in (None, 0):
            return f"{clock} {tool} failed: {target} exit {code}"
        return f"{clock} {tool:<12} {str(target):<24} done"
    if kind == "test.completed":
        code = payload.get("exit_code")
        name = payload.get("name") or target
        if code not in (None, 0):
            return f"{clock} test failed: {name}"
        return f"{clock} test passed: {name}"
    if kind == "artifact.changed":
        path = payload.get("path") or target
        line = f"{clock} changed      {path}"
        intent = payload.get("intent") or {}
        reqs = [str(item) for item in intent.get("requirements") or []]
        workflows = [str(item) for item in intent.get("workflows") or []]
        risk = intent.get("risk")
        if reqs:
            line += "\n            REQ: " + ", ".join(reqs)
        if workflows:
            line += "\n            workflow: " + ", ".join(workflows)
        if risk:
            line += f"\n            risk: {risk}"
        relation = intent.get("relation")
        if relation:
            line += f"\n            relation: {relation}"
        for hit in payload.get("conflicts") or []:
            dec_id = hit.get("id") or ""
            statement = hit.get("statement") or ""
            line += f"\n            CONFLICT: {dec_id} — {statement}"
        if payload.get("drift"):
            line += "\n            TASK DRIFT"
            if (payload.get("drift") or {}).get("confirm"):
                line += "\n            CONFIRM"
        return line
    if kind == "finding.created":
        return f"{clock} Finding      {payload.get('id') or target}  {payload.get('severity') or ''}".rstrip()
    if kind == "verification.completed":
        return f"{clock} verified     {payload.get('result') or target}"
    if kind == "claim.created":
        return f"{clock} claim        {payload.get('statement') or 'COMPLETE'}"
    return None


def _clock(at: str | None) -> str:
    text = str(at or "")
    if "T" in text:
        return text.split("T", 1)[1][:8]
    return (text[11:19] if len(text) >= 19 else text) or "--:--:--"
