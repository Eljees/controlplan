"""Task completion proof bundle and FIX REMAINING send-back.

Agent claim is displayed, not trusted. Final recommendation comes from verify.
"""

from __future__ import annotations

import json
from typing import Any

from agentctl.verify import verify_task
from control_kernel.workspace import Workspace

_MERGE = "MERGE"
_HOLD = "DO NOT MERGE"


def build_proof(ws: Workspace, contract: dict[str, Any]) -> dict[str, Any]:
    """Assemble a completion report from last verify + session timeline."""
    task_id = str(contract.get("id") or "")
    row = ws.records.get_task_row(task_id) if task_id else None
    outcome = _last_outcome(ws, task_id)
    required = list(contract.get("required") or [])
    if outcome:
        verified_result = str(outcome.get("result") or "UNKNOWN")
        failed = list(outcome.get("failed") or [])
        unknown = list(outcome.get("unknown") or [])
        passing = [item for item in required if item not in failed and item not in unknown]
    else:
        scored = verify_task(required, {}, forbidden=contract.get("forbidden"))
        verified_result = scored["result"]
        failed = list(scored["failed"])
        unknown = list(scored["unknown"])
        passing = []
    claimed = bool((row or {}).get("claimed"))
    occurrence = contract.get("occurrence") or (row or {}).get("occurrence")
    files = _changed_files(ws, occurrence)
    tests = _test_counts(ws, occurrence)
    findings = list((outcome or {}).get("findings") or []) or ws.records.list_findings()
    high = [item for item in findings if str(item.get("severity") or "").upper() in {"HIGH", "CRITICAL"}]
    recommendation = _MERGE if verified_result == "PASS" else _HOLD
    return {
        "task": task_id,
        "objective": contract.get("objective") or "",
        "agent": (row or {}).get("assigned_agent") or contract.get("assigned_agent"),
        "agent_claim": "COMPLETE" if claimed else None,
        "verified_result": verified_result,
        "status": (row or {}).get("status"),
        "version": (row or {}).get("version") or contract.get("version"),
        "requirements": {
            "required": len(required),
            "verified": len(passing),
            "passing": passing,
            "failed": failed,
            "unknown": unknown,
        },
        "code": {"files": files, "changed": len(files)},
        "tests": tests,
        "workflows": _workflows(outcome),
        "findings": findings,
        "findings_high": len(high),
        "authority_violations": _denies(ws, occurrence),
        "regressed": _regressed(ws, task_id),
        "recommendation": recommendation,
        "occurrence": occurrence,
    }


def render_proof(bundle: dict[str, Any]) -> str:
    req = bundle.get("requirements") or {}
    tests = bundle.get("tests") or {}
    files = (bundle.get("code") or {}).get("files") or []
    workflows = bundle.get("workflows") or {}
    wf_lines = [f"{name}  {result}" for name, result in workflows.items()] or ["(none)"]
    file_block = "\n".join(files) if files else "(none)"
    failed_tests = tests.get("failed_names") or []
    lines = [
        "TASK COMPLETION REPORT",
        "",
        "Task",
        str(bundle.get("objective") or bundle.get("task") or "-"),
        str(bundle.get("task") or "-"),
        "",
        "Agent claim",
        str(bundle.get("agent_claim") or "(none)"),
        "",
        "Verified result",
        str(bundle.get("verified_result") or "UNKNOWN"),
        "",
        "Requirements",
        f"{req.get('verified', 0)}/{req.get('required', 0)}",
        "",
        "Code",
        f"{(bundle.get('code') or {}).get('changed', 0)} files changed",
        file_block,
        "",
        "Tests",
        f"{tests.get('passed', 0)} passed",
        f"{tests.get('failed', 0)} failed",
    ]
    if failed_tests:
        lines.extend(str(name) for name in failed_tests)
    lines.extend(
        [
            "",
            "Workflows",
            *wf_lines,
            "",
            "Regressions",
            str(int(bool(bundle.get("regressed")))),
            "",
            "Findings",
            f"{bundle.get('findings_high', 0)} HIGH",
            "",
            "Authority violations",
            str(bundle.get("authority_violations") or 0),
            "",
            "Final recommendation",
            str(bundle.get("recommendation") or _HOLD),
            "",
        ]
    )
    return "\n".join(lines)


def render_send_back(bundle: dict[str, Any]) -> str:
    req = bundle.get("requirements") or {}
    failed = list(req.get("failed") or [])
    unknown = list(req.get("unknown") or [])
    passing = list(req.get("passing") or [])
    if not failed and not unknown:
        return (
            "No remaining requirements.\n"
            f"Verified result: {bundle.get('verified_result') or 'PASS'}\n"
        )
    tests = bundle.get("tests") or {}
    evidence_lines: list[str] = []
    for name in tests.get("failed_names") or []:
        evidence_lines.append(f"test failed: {name}")
    for path in (bundle.get("code") or {}).get("files") or []:
        evidence_lines.append(str(path))
    for finding in bundle.get("findings") or []:
        observed = finding.get("observed") or finding.get("id")
        if observed:
            evidence_lines.append(str(observed))
    failed_block = "\n".join(f"- {item}" for item in failed) or "(none)"
    unknown_block = "\n".join(f"- {item}" for item in unknown) or "(none)"
    passing_block = "\n".join(f"- {item}" for item in passing) or "(none)"
    evidence_block = "\n".join(f"- {item}" for item in evidence_lines) or "(none)"
    return (
        "FIX REMAINING\n"
        "\n"
        "Task remains incomplete.\n"
        f"Task: {bundle.get('task') or '-'}\n"
        f"Verified result: {bundle.get('verified_result') or 'UNKNOWN'}\n"
        "\n"
        "Failed requirement:\n"
        f"{failed_block}\n"
        "\n"
        "Evidence:\n"
        f"{evidence_block}\n"
        "\n"
        "Unknown:\n"
        f"{unknown_block}\n"
        "\n"
        "Do not modify already passing requirements:\n"
        f"{passing_block}\n"
        "\n"
        "Verify before claiming completion.\n"
    )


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


def _session_of(occurrence: str | None) -> str | None:
    if not occurrence:
        return None
    text = str(occurrence)
    if text.startswith("session:"):
        return text
    return f"session:{text}"


def _changed_files(ws: Workspace, occurrence: str | None) -> list[str]:
    events = ws.records.list_session_events(
        session=_session_of(occurrence),
        types=["artifact.changed"],
        limit=500,
    )
    seen: list[str] = []
    for event in events:
        payload = event.get("payload") or {}
        path = payload.get("path") or event.get("target")
        if path and path not in seen:
            seen.append(str(path))
    return seen


def _test_counts(ws: Workspace, occurrence: str | None) -> dict[str, Any]:
    events = ws.records.list_session_events(
        session=_session_of(occurrence),
        types=["test.completed"],
        limit=500,
    )
    passed = 0
    failed = 0
    failed_names: list[str] = []
    for event in events:
        payload = event.get("payload") or {}
        code = payload.get("exit_code")
        name = payload.get("name") or event.get("target") or "test"
        if code in (None, 0):
            passed += 1
        else:
            failed += 1
            failed_names.append(str(name))
    return {"passed": passed, "failed": failed, "failed_names": failed_names}


def _workflows(outcome: dict[str, Any] | None) -> dict[str, str]:
    if not outcome:
        return {}
    listed = outcome.get("workflows")
    if isinstance(listed, dict):
        return {str(key): str(value) for key, value in listed.items()}
    single = outcome.get("workflow")
    if isinstance(single, dict) and single.get("result"):
        name = str(single.get("name") or single.get("workflow") or "workflow")
        return {name: str(single["result"])}
    return {}


def _denies(ws: Workspace, occurrence: str | None) -> int:
    events = ws.records.list_session_events(
        session=_session_of(occurrence),
        types=["authorization.decided"],
        limit=500,
    )
    count = 0
    for event in events:
        decision = str((event.get("payload") or {}).get("decision") or "").upper()
        if decision == "DENY":
            count += 1
    return count


def _regressed(ws: Workspace, task_id: str) -> bool:
    if not task_id:
        return False
    saw_pass = False
    for row in ws.records.list_task_outcomes():
        if row.get("task_id") != task_id:
            continue
        if row.get("status") == "passed":
            saw_pass = True
        elif saw_pass and row.get("status") in {"failed", "partial"}:
            return True
    return False
