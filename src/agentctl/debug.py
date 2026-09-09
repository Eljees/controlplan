from __future__ import annotations

from typing import Any, Iterable

from agentctl.incremental import plan_incremental

DIVERGENCE = {
    "existing sessions revoked": "SessionService.revoke_all (or revoke_sessions) missing from reset path",
    "token single-use": "reset token used_at / consumed flag missing",
    "token expiry <= 30 minutes": "expires_at / timedelta check missing",
    "unguarded-endpoint": "Depends / login_required missing on protected route",
    "authentication-absent": "protected surface has no authentication boundary",
    "tenant-scoping-absent": "org_id compared in query/authorization missing",
    "suspension-not-enforced": "suspend does not invalidate sessions",
    "password-reset-incomplete": "reset body has no expiry, single-use, and session revoke",
    "forbidden:expose reset tokens": "admin_dashboard returns token list",
}


def probable_divergence(
    failed: Iterable[str] | None = None,
    findings: Iterable[dict[str, Any]] | None = None,
) -> list[str]:
    seen: list[str] = []
    for item in failed or []:
        hint = DIVERGENCE.get(item) or DIVERGENCE.get(item.removeprefix("forbidden:"))
        if hint and hint not in seen:
            seen.append(hint)
    for finding in findings or []:
        category = str(finding.get("category") or "")
        hint = DIVERGENCE.get(category)
        if hint and hint not in seen:
            seen.append(hint)
    return seen


def format_task_debug(
    *,
    task: str,
    agent: str,
    authority: str,
    changed: Iterable[str],
    outcome: dict[str, Any],
    claimed: str = "COMPLETE",
) -> str:
    """PDF §28 / §58 developer-visible task report. Agent claim is displayed, not trusted."""
    changed_list = list(changed)
    failed = outcome.get("failed") or []
    result = str(outcome.get("result") or "UNKNOWN")
    if result in {"FAIL", "PARTIAL"} and failed:
        result = f"{result} / BLOCK"
    failure_lines = "\n".join(f"✕ {item}" for item in failed) or "(none)"
    changed_block = "\n".join(changed_list) if changed_list else "(none)"
    divergences = probable_divergence(failed, outcome.get("findings"))
    graph = plan_incremental(changed_list)
    for extra in graph.get("call_graph") or []:
        note = f"call graph fan-out: {extra}"
        if note not in divergences:
            divergences.append(note)
    divergence_block = "\n".join(divergences) if divergences else "(none)"
    return (
        "TASK DEBUG\n"
        "Task:\n"
        f"{task}\n"
        "Agent:\n"
        f"{agent}\n"
        "Authority:\n"
        f"{authority}\n"
        "Agent claimed:\n"
        f"{claimed}\n"
        "Changed:\n"
        f"{changed_block}\n"
        "Expected:\n"
        f"{outcome.get('required', 0)} required behaviors\n"
        "Verified:\n"
        f"{outcome.get('verified', 0)}\n"
        "Failure:\n"
        f"{failure_lines}\n"
        "Probable divergence:\n"
        f"{divergence_block}\n"
        "RESULT:\n"
        f"{result}\n"
    )
