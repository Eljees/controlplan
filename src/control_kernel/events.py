"""Session timeline events. Observer of decisions, never part of authorize().

Canonical telemetry is structured events in records.sqlite — not chat
transcripts. If this recorder fails, authorization still works.
"""

from __future__ import annotations

from typing import Any

from control_kernel.authorize import Decision
from control_kernel.time import iso_now

EVENT_TYPES = frozenset(
    {
        "session.started",
        "session.ended",
        "task.activated",
        "task.changed",
        "task.claimed_complete",
        "tool.requested",
        "tool.started",
        "tool.completed",
        "authorization.decided",
        "confirmation.requested",
        "artifact.read",
        "artifact.changed",
        "test.started",
        "test.completed",
        "finding.created",
        "finding.updated",
        "finding.resolved",
        "verification.started",
        "verification.requirement_updated",
        "verification.completed",
        "claim.created",
        "policy.changed",
        "policy.stale",
        "dec.recorded",
        "dec.conflicted",
        "task.drifted",
        "checkpoint.saved",
        "checkpoint.restored",
        "handoff.created",
    }
)


class EventError(ValueError):
    """Invalid session event."""


def session_id_for(occurrence: str | None, explicit: str | None = None) -> str | None:
    if explicit:
        return str(explicit)
    if not occurrence:
        return None
    text = str(occurrence)
    if text.startswith("session:"):
        return text
    return f"session:{text}"


def validate_event_type(event_type: str) -> str:
    if event_type not in EVENT_TYPES:
        raise EventError(f"unknown session event type {event_type!r}")
    return event_type


def emit_intercept_timeline(
    records: Any,
    *,
    decision: Decision,
    actor: str,
    tool: str,
    target: str | None,
    occurrence: str,
    task: str | None = None,
    file: str | None = None,
    executed: bool = False,
    result: Any = None,
    at: str | None = None,
    assurance: str | None = None,
    intent: dict[str, Any] | None = None,
) -> None:
    """Record request + decision (+ completion if this process ran the tool).

    Must be called after authorize() returns. Must not raise into intercept.
    """
    when = at or iso_now()
    session = session_id_for(occurrence)
    if session and not records.has_session_events(session):
        records.ensure_session(session, actor=actor)
        records.append_session_event(
            "session.started",
            at=when,
            session=session,
            occurrence=occurrence,
            actor=actor,
            payload={"assurance": assurance, "task": task},
        )
    records.append_session_event(
        "tool.requested",
        at=when,
        session=session,
        occurrence=occurrence,
        actor=actor,
        tool=tool,
        target=target or file,
        payload={"task": task, "file": file},
    )
    why = decision.why.model_dump() if decision.why else None
    records.append_session_event(
        "authorization.decided",
        at=when,
        session=session,
        occurrence=occurrence,
        actor=actor,
        tool=tool,
        target=decision.target or target or file,
        payload={
            "decision": decision.outcome.upper(),
            "allowed": decision.allowed,
            "denied_reason": decision.denied_reason,
            "why": why,
            "authorization": (why or {}).get("authorization") if isinstance(why, dict) else None,
            "assurance": assurance,
            "task": task,
        },
    )
    if decision.outcome == "confirm":
        records.append_session_event(
            "confirmation.requested",
            at=when,
            session=session,
            occurrence=occurrence,
            actor=actor,
            tool=tool,
            target=decision.target or target or file,
            payload={"denied_reason": decision.denied_reason, "why": why},
        )
    if not executed:
        return
    exit_code = _exit_code(result)
    records.append_session_event(
        "tool.completed",
        at=when,
        session=session,
        occurrence=occurrence,
        actor=actor,
        tool=tool,
        target=target or file,
        payload={"exit_code": exit_code, "executed": True},
    )
    if file:
        records.append_session_event(
            "artifact.changed",
            at=when,
            session=session,
            occurrence=occurrence,
            actor=actor,
            tool=tool,
            target=file,
            payload={"path": file, **({"intent": intent} if intent else {})},
        )


def ingest_reported_event(records: Any, payload: dict[str, Any], *, at: str | None = None) -> dict[str, Any]:
    """Adapter-reported post-action event. Does not call authorize()."""
    event_type = validate_event_type(str(payload.get("type") or ""))
    occurrence = payload.get("occurrence")
    session = session_id_for(occurrence, payload.get("session"))
    actor = payload.get("actor")
    if session and event_type == "session.started":
        records.ensure_session(str(session), actor=str(actor) if actor else None)
    seq = records.append_session_event(
        event_type,
        at=at or iso_now(),
        session=session,
        occurrence=occurrence,
        actor=actor,
        tool=payload.get("tool"),
        target=payload.get("target") or payload.get("path"),
        payload={k: v for k, v in payload.items() if k not in {"type"}},
    )
    return {"seq": seq, "type": event_type, "session": session}


def _exit_code(result: Any) -> int | None:
    if isinstance(result, dict):
        if "exit_code" in result:
            try:
                return int(result["exit_code"])
            except (TypeError, ValueError):
                return None
        if result.get("ok") is True:
            return 0
        if result.get("ok") is False:
            return 1
    return 0 if result is not None else None
