"""Capability catalog: list / describe with tools and grant_status.

This is UX over the entity graph. It does not authorize.
"""

from __future__ import annotations

import json
from typing import Any

from control_kernel.constraints import format_constraints
from control_kernel.entities import Entity, EntityStore
from control_kernel.ids import Kind
from control_kernel.time import iso_now
from control_kernel.tool_risk import risk_report


def tools_of(store: EntityStore, capability_id: str) -> list[str]:
    cap = store.get(capability_id)
    if cap is None:
        return []
    try:
        listed = json.loads(cap.properties.get("tools") or "[]")
    except json.JSONDecodeError:
        return []
    return [str(item) for item in listed] if isinstance(listed, list) else []


def authorization_status(auth: Entity, *, at: str, store: EntityStore | None = None) -> str:
    if store is not None:
        return store.authorization_status(auth, at=at)
    if auth.properties.get("revoked_at") or auth.properties.get("status") == "revoked":
        return "revoked"
    status = auth.properties.get("status") or ""
    if status in {"pending", "denied"}:
        return status
    valid_from = auth.properties.get("valid_from") or ""
    valid_until = auth.properties.get("valid_until") or ""
    if valid_from and valid_from > at:
        return "pending"
    if valid_until and valid_until <= at:
        return "expired"
    if auth.properties.get("must_confirm") == "true":
        return "confirm"
    return "active"


def capability_grant_status(store: EntityStore, capability_id: str, *, at: str) -> str:
    seen: list[str] = []
    for auth in store.by_kind(Kind.AUTHORIZATION):
        if capability_id not in store.granted_capabilities(auth.id):
            continue
        seen.append(store.authorization_status(auth, at=at))
    if any(status in {"active", "confirm"} for status in seen):
        return "active"
    if "pending" in seen:
        return "pending"
    if "denied" in seen:
        return "denied"
    if "superseded" in seen:
        return "superseded"
    if seen:
        return "revoked"
    return "none"


def grant_record(store: EntityStore, auth: Entity, *, at: str) -> dict[str, Any]:
    caps = store.granted_capabilities(auth.id)
    tools: list[str] = []
    for cap_id in caps:
        tools.extend(tools_of(store, cap_id))
    stored = store.constraints_of(auth.id)
    constraints = stored if isinstance(stored, dict) else {}
    requested = store.requested_constraints_of(auth.id)
    report = risk_report(tools)
    return {
        "id": auth.id,
        "principal": auth.properties.get("principal") or "",
        "capability": caps[0] if len(caps) == 1 else caps,
        "tools": tools,
        "risk": report["risk"],
        "unrestricted_shell": report["unrestricted_shell"],
        "grantor": store.granted_by(auth.id),
        "requested_by": auth.properties.get("requested_by") or "",
        "scope": store.scopes_of(auth.id),
        "constraints": constraints,
        "requested_constraints": requested,
        "must_confirm": auth.properties.get("must_confirm") == "true",
        "lifetime": store.lifetime_of(auth.id),
        "session": store.session_of(auth.id) or None,
        "valid_from": auth.properties.get("valid_from") or None,
        "valid_until": auth.properties.get("valid_until") or None,
        "grant_status": store.authorization_status(auth, at=at),
        "constraints_text": format_constraints(constraints),
        "version": store.grant_version(auth.id),
        "supersedes": auth.properties.get("supersedes") or None,
        "superseded_by": auth.properties.get("superseded_by") or None,
    }


def describe_capability(store: EntityStore, capability_id: str, *, at: str | None = None) -> dict[str, Any] | None:
    cap = store.get(capability_id)
    if cap is None or cap.kind != Kind.CAPABILITY:
        return None
    when = at or iso_now()
    tools = tools_of(store, capability_id)
    report = risk_report(tools)
    grants = [
        grant_record(store, auth, at=when)
        for auth in store.by_kind(Kind.AUTHORIZATION)
        if capability_id in store.granted_capabilities(auth.id)
    ]
    return {
        "id": cap.id,
        "kind": "capability",
        "label": cap.label,
        "tools": tools,
        "risk": report["risk"],
        "unrestricted_shell": report["unrestricted_shell"],
        "prefer": report["prefer"],
        "tools_version": int(cap.properties.get("tools_version") or "1"),
        "grant_status": capability_grant_status(store, capability_id, at=when),
        "grants": grants,
        "input": {
            "type": "object",
            "description": "authorize(actor, tool, target, occurrence, arguments)",
            "properties": {
                "tool": {"type": "string", "enum": tools} if tools else {"type": "string"},
                "target": {"type": ["string", "null"]},
                "occurrence": {"type": ["string", "null"]},
                "arguments": {
                    "type": "object",
                    "description": "Tool inputs checked against grant constraints (const/maximum/minimum/in/not_in).",
                },
            },
        },
    }


def list_capabilities(store: EntityStore, *, at: str | None = None) -> list[dict[str, Any]]:
    when = at or iso_now()
    rows = []
    for cap in store.by_kind(Kind.CAPABILITY):
        described = describe_capability(store, cap.id, at=when)
        if described:
            rows.append(described)
    return sorted(rows, key=lambda row: row["id"])


def list_grants(store: EntityStore, *, at: str | None = None) -> list[dict[str, Any]]:
    when = at or iso_now()
    return [grant_record(store, auth, at=when) for auth in store.by_kind(Kind.AUTHORIZATION)]
