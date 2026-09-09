from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field

from control_kernel.constraints import constraints_satisfy
from control_kernel.entities import EntityStore
from control_kernel.time import iso_now

WHY_REQUIRED = ("authorization", "grantor", "capability", "chain")


class Why(BaseModel):
    authorization: str
    grantor: str
    capability: str
    chain: list[str]
    mode: str
    scope: list[str] = Field(default_factory=list)
    constraints: dict[str, Any] = Field(default_factory=dict)
    lifetime: str = "durable"
    session: str | None = None
    valid_from: str | None = None
    valid_until: str | None = None


class Decision(BaseModel):
    allowed: bool
    actor: str
    tool: str
    target: str | None
    occurrence: str | None
    denied_reason: str | None = None
    why: Why | None = None
    outcome: str = "deny"


def normalize_tool(tool_name: str) -> str:
    name = tool_name.strip()
    if name.lower().startswith("hermes:"):
        name = name.split(":", 1)[1]
    return name.lower()


def finalize_decision(decision: Decision) -> Decision:
    outcome = decision.outcome or ("allow" if decision.allowed else "deny")
    if outcome == "confirm":
        why = decision.why
        missing = why is None or any(not getattr(why, field) for field in WHY_REQUIRED)
        if missing:
            return Decision(
                allowed=False,
                actor=decision.actor,
                tool=decision.tool,
                target=decision.target,
                occurrence=decision.occurrence,
                denied_reason="incomplete_why",
                why=None,
                outcome="deny",
            )
        decision.allowed = False
        decision.outcome = "confirm"
        return decision
    if not decision.allowed:
        decision.why = None
        decision.outcome = "deny"
        return decision
    why = decision.why
    missing = why is None or any(not getattr(why, field) for field in WHY_REQUIRED)
    if missing:
        return Decision(
            allowed=False,
            actor=decision.actor,
            tool=decision.tool,
            target=decision.target,
            occurrence=decision.occurrence,
            denied_reason="incomplete_why",
            why=None,
            outcome="deny",
        )
    decision.outcome = "allow"
    return decision


def authorize(
    store: EntityStore,
    actor: str,
    tool: str,
    target: str | None,
    occurrence: str | None,
    *,
    at: str | None = None,
    arguments: dict[str, Any] | None = None,
) -> Decision:
    tool_n = normalize_tool(tool)
    try:
        return finalize_decision(
            _authorize_inner(
                store,
                actor,
                tool_n,
                target,
                occurrence,
                at=at or iso_now(),
                arguments=arguments,
            )
        )
    except Exception:
        return Decision(
            allowed=False,
            actor=actor,
            tool=tool_n,
            target=target,
            occurrence=occurrence,
            denied_reason="authorize_exception",
            why=None,
            outcome="deny",
        )


def _arguments_key(arguments: dict[str, Any] | None) -> str:
    if not arguments:
        return ""
    return json.dumps(arguments, sort_keys=True, default=str)


def _authorize_inner(
    store: EntityStore,
    actor: str,
    tool: str,
    target: str | None,
    occurrence: str | None,
    *,
    at: str,
    arguments: dict[str, Any] | None,
) -> Decision:
    cache_key = (
        actor,
        tool,
        target or "",
        occurrence or "",
        _arguments_key(arguments),
        store.policy_epoch,
    )
    cached = store.policy_cache.get(cache_key)
    if cached is not None:
        return cached

    mode = "direct"
    chain_actors = [actor]
    matches, constraint_reason = _covering(store, actor, tool, target, occurrence, at, arguments)
    if not matches:
        parent = store.live_delegation_parent(actor, occurrence)
        if parent:
            matches, constraint_reason = _covering(
                store, parent, tool, target, occurrence, at, arguments
            )
            mode = "delegated"
            chain_actors = [actor, parent]

    base = Decision(
        allowed=False,
        actor=actor,
        tool=tool,
        target=target,
        occurrence=occurrence,
        denied_reason=constraint_reason or "no_authorization",
        why=None,
    )
    if not matches:
        store.policy_cache[cache_key] = base
        return base

    auth, cap_id = matches[0]
    grantor = store.granted_by(auth.id)
    if not grantor.startswith("user:"):
        base.denied_reason = "no_authorizer"
        store.policy_cache[cache_key] = base
        return base

    chain: list[str] = []
    for node in [*chain_actors, grantor]:
        if node not in chain:
            chain.append(node)

    scopes = store.scopes_of(auth.id)
    stored = store.constraints_of(auth.id)
    why = Why(
        authorization=auth.id,
        grantor=grantor,
        capability=cap_id,
        chain=chain,
        mode=mode,
        scope=scopes,
        constraints=stored if isinstance(stored, dict) else {},
        lifetime=store.lifetime_of(auth.id),
        session=store.session_of(auth.id) or None,
        valid_from=auth.properties.get("valid_from") or None,
        valid_until=auth.properties.get("valid_until") or None,
    )
    if auth.properties.get("must_confirm") == "true":
        confirmed = Decision(
            allowed=False,
            actor=actor,
            tool=tool,
            target=target,
            occurrence=occurrence,
            denied_reason=None,
            why=why,
            outcome="confirm",
        )
        store.policy_cache[cache_key] = confirmed
        return confirmed
    allowed = Decision(
        allowed=True,
        actor=actor,
        tool=tool,
        target=target,
        occurrence=occurrence,
        denied_reason=None,
        why=why,
        outcome="allow",
    )
    store.policy_cache[cache_key] = allowed
    return allowed


def _covering(
    store: EntityStore,
    principal: str,
    tool: str,
    target: str | None,
    occurrence: str | None,
    at: str,
    arguments: dict[str, Any] | None,
) -> tuple[list[tuple[Any, str]], str | None]:
    found: list[tuple[Any, str]] = []
    constraint_reason: str | None = None
    project_policy = store.has_durable_policy(principal, tool, at=at)
    for auth in store.live_authorizations(principal, at=at):
        if not store.session_covers(auth.id, occurrence):
            continue
        if project_policy and store.lifetime_of(auth.id) == "session":
            continue
        if not store.scope_matches(auth.id, target):
            continue
        caps = [
            cap_id
            for cap_id in store.granted_capabilities(auth.id)
            if store.capability_allows_tool(cap_id, tool)
        ]
        if not caps:
            continue
        reason = constraints_satisfy(store.constraints_of(auth.id), arguments)
        if reason:
            if constraint_reason != "unknown_constraint_operator":
                constraint_reason = reason
            continue
        for cap_id in caps:
            found.append((auth, cap_id))
    found.sort(key=lambda item: 0 if store.lifetime_of(item[0].id) == "durable" else 1)
    return found, constraint_reason
