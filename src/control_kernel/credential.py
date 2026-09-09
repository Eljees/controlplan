"""Short-lived capability credentials: a runtime projection of the grant graph.

The authorization graph remains the source of truth. A credential proves a
bounded slice (agent, optional occurrence, capabilities, scope, TTL, audience)
so a process can bind to an Agent without the caller inventing ``AGENTD_ACTOR``.
``authorize()`` still decides the exact call.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Iterable, Protocol
from uuid import uuid4

from cryptography.exceptions import InvalidSignature

from control_kernel.constraints import (
    ConstraintError,
    constraints_is_subset,
    constraints_satisfy,
    normalize_constraints,
)
from control_kernel.entities import EntityStore
from control_kernel.ids import Kind, make_id, slugify
from control_kernel.scope import is_glob, scope_pattern_matches, scope_set_matches
from control_kernel.time import iso_now, parse_iso
from control_kernel.trust import TrustLog

TOKEN_PREFIX = "acp1"
DEFAULT_TTL_SECONDS = 3600
DEFAULT_AUDIENCE = "agentd://local"
INSTALL_TTL_SECONDS = 8 * 3600


class CredentialError(ValueError):
    """Credential issue/verify/attenuate failed. ``reason`` is a stable deny code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        super().__init__(detail or reason)


class ReplayStore(Protocol):
    """Live-jti allowlist. ``replay=None`` keeps verify crypto-only."""

    def register(self, claims: dict[str, Any]) -> None: ...

    def check(self, claims: dict[str, Any], *, at: str | None = None) -> None: ...


def parse_ttl(text: str) -> int:
    """Parse ``60``, ``60s``, ``10m``, ``2h``, ``1d`` into seconds."""
    raw = (text or "").strip().lower()
    if not raw:
        raise CredentialError("invalid_ttl", "empty ttl")
    unit = "s"
    if raw[-1] in {"s", "m", "h", "d"} and not raw[-1].isdigit():
        unit = raw[-1]
        raw = raw[:-1]
    try:
        amount = int(raw)
    except ValueError as exc:
        raise CredentialError("invalid_ttl", f"invalid ttl: {text!r}") from exc
    if amount < 0:
        raise CredentialError("invalid_ttl", "ttl must be non-negative")
    multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return amount * multipliers[unit]


def capability_id(name: str) -> str:
    text = (name or "").strip()
    if text.startswith("capability:"):
        return text
    return make_id(Kind.CAPABILITY, text)


def live_capability_ids(store: EntityStore, principal: str, *, at: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for auth in store.live_authorizations(principal, at=at):
        for cap_id in store.granted_capabilities(auth.id):
            if cap_id not in seen:
                seen.add(cap_id)
                found.append(cap_id)
    return found


def live_scope_union(store: EntityStore, principal: str, *, at: str, capabilities: Iterable[str] | None) -> list[str]:
    """Union of grant scopes covering the named capabilities. Empty = unrestricted."""
    wanted = set(capabilities or [])
    scopes: list[str] = []
    seen: set[str] = set()
    matched = False
    unrestricted = False
    for auth in store.live_authorizations(principal, at=at):
        caps = store.granted_capabilities(auth.id)
        if wanted and not wanted.intersection(caps):
            continue
        matched = True
        listed = store.scopes_of(auth.id)
        if not listed:
            unrestricted = True
            continue
        for item in listed:
            if item not in seen:
                seen.add(item)
                scopes.append(item)
    if not matched or unrestricted:
        return []
    return scopes


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def encode_token(claims: dict[str, Any], signature: bytes) -> str:
    payload = b64url_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return f"{TOKEN_PREFIX}.{payload}.{b64url_encode(signature)}"


def split_token(token: str) -> tuple[dict[str, Any], bytes]:
    try:
        prefix, payload, sig = (token or "").strip().split(".")
    except ValueError as exc:
        raise CredentialError("invalid_credential", "malformed token") from exc
    if prefix != TOKEN_PREFIX:
        raise CredentialError("invalid_credential", "unknown token prefix")
    try:
        claims = json.loads(b64url_decode(payload).decode("utf-8"))
        signature = b64url_decode(sig)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CredentialError("invalid_credential", "malformed token") from exc
    if not isinstance(claims, dict):
        raise CredentialError("invalid_credential", "payload is not an object")
    return claims, signature


def _add_seconds(at: str, seconds: int) -> str:
    parsed = datetime.fromisoformat(parse_iso(at).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (parsed + timedelta(seconds=seconds)).replace(microsecond=0).isoformat()


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    return [str(item) for item in value if item]


def scope_is_subset(child: Iterable[str], parent: Iterable[str]) -> bool:
    """True when child scope cannot reach outside parent. Empty parent = unrestricted."""
    parent_list = [s for s in parent if s]
    child_list = [s for s in child if s]
    if not parent_list:
        return True
    if not child_list:
        return False
    parent_neg = {s[1:] for s in parent_list if s.startswith("!")}
    child_neg = {s[1:] for s in child_list if s.startswith("!")}
    if not parent_neg.issubset(child_neg):
        return False
    parent_pos = [s for s in parent_list if not s.startswith("!")]
    child_pos = [s for s in child_list if not s.startswith("!")]
    if parent_pos and not child_pos:
        return False
    return all(any(_pattern_covers(parent_pat, child_pat) for parent_pat in parent_pos) for child_pat in child_pos)


def _pattern_covers(parent: str, child: str) -> bool:
    if parent == child:
        return True
    if parent.endswith("/") and not is_glob(parent):
        if child.startswith(parent):
            return True
        if not is_glob(child) and not child.startswith("!"):
            return scope_pattern_matches(parent, child)
    return False


def issue(
    trust: TrustLog,
    store: EntityStore | None,
    *,
    agent_id: str,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    occurrence_id: str | None = None,
    audience: str = DEFAULT_AUDIENCE,
    capabilities: Iterable[str] | None = None,
    scope: Iterable[str] | None = None,
    constraints: dict[str, Any] | None = None,
    policy_version: int | None = None,
    at: str | None = None,
    lineage: list[dict[str, str]] | None = None,
    replay: ReplayStore | None = None,
) -> str:
    """Mint a credential that cannot name capabilities the graph does not grant."""
    issued_at = parse_iso(at or iso_now())
    if ttl_seconds <= 0:
        raise CredentialError("invalid_ttl", "ttl must be positive")
    requested = [capability_id(item) for item in (capabilities or [])]
    live: list[str] = []
    if store is not None:
        live = live_capability_ids(store, agent_id, at=issued_at)
        if requested:
            extra = [item for item in requested if item not in live]
            if extra:
                raise CredentialError(
                    "delegation_amplification",
                    f"capabilities not granted to {agent_id}: {', '.join(extra)}",
                )
            caps: list[str] | None = requested
        else:
            caps = live or None
        granted_scope = live_scope_union(store, agent_id, at=issued_at, capabilities=caps)
        requested_scope = _as_list(scope)
        if requested_scope:
            if not scope_is_subset(requested_scope, granted_scope):
                raise CredentialError("delegation_amplification", "scope is outside granted scope")
            scopes = requested_scope
        else:
            scopes = []
    else:
        caps = requested or None
        scopes = _as_list(scope)

    claims: dict[str, Any] = {
        "v": 1,
        "typ": "capability_credential",
        "agent_id": agent_id,
        "audience": audience or DEFAULT_AUDIENCE,
        "issued_at": issued_at,
        "expires_at": _add_seconds(issued_at, ttl_seconds),
        "kid": trust.kid,
        "jti": uuid4().hex,
        "lineage": list(lineage or []),
    }
    if occurrence_id:
        claims["occurrence_id"] = occurrence_id
    if caps is not None:
        claims["capabilities"] = caps
    if scopes:
        claims["scope"] = scopes
    if constraints:
        try:
            claims["constraints"] = normalize_constraints(constraints)
        except ConstraintError as exc:
            raise CredentialError("invalid_credential", str(exc)) from exc
    version = policy_version
    if version is None and store is not None:
        version = int(getattr(store, "policy_version", 0) or 0)
    if version is not None:
        claims["policy_version"] = version
    signature = trust.sign_canonical(claims)
    if replay is not None:
        replay.register(claims)
    return encode_token(claims, signature)


def verify(
    trust: TrustLog,
    token: str,
    *,
    at: str | None = None,
    audience: str | None = None,
    replay: ReplayStore | None = None,
) -> dict[str, Any]:
    claims, signature = split_token(token)
    if claims.get("typ") != "capability_credential" or claims.get("v") != 1:
        raise CredentialError("invalid_credential", "unexpected token type")
    if claims.get("kid") != trust.kid:
        raise CredentialError("invalid_credential", "kid mismatch")
    now = parse_iso(at or iso_now())
    expires = str(claims.get("expires_at") or "")
    if not expires or expires <= now:
        raise CredentialError("credential_expired", "credential expired")
    expected_aud = audience or DEFAULT_AUDIENCE
    token_aud = str(claims.get("audience") or DEFAULT_AUDIENCE)
    if token_aud != expected_aud:
        raise CredentialError("audience_mismatch", f"audience {token_aud} != {expected_aud}")
    try:
        trust.verify_canonical(claims, signature)
    except (InvalidSignature, ValueError) as exc:
        raise CredentialError("invalid_credential", "invalid signature") from exc
    if not claims.get("agent_id"):
        raise CredentialError("invalid_credential", "missing agent_id")
    if replay is not None:
        replay.check(claims, at=now)
    return claims


def attenuate(
    trust: TrustLog,
    parent_token: str,
    *,
    agent_id: str,
    occurrence_id: str,
    ttl_seconds: int | None = None,
    capabilities: Iterable[str] | None = None,
    scope: Iterable[str] | None = None,
    constraints: dict[str, Any] | None = None,
    audience: str | None = None,
    at: str | None = None,
    store: EntityStore | None = None,
    replay: ReplayStore | None = None,
) -> str:
    """Issue a child credential that cannot exceed the parent slice."""
    now = parse_iso(at or iso_now())
    parent = verify(trust, parent_token, at=now, audience=audience, replay=replay)
    parent_occ = str(parent.get("occurrence_id") or "")
    if not occurrence_id:
        raise CredentialError("delegation_amplification", "child occurrence is required")
    if parent_occ and occurrence_id == parent_occ:
        raise CredentialError("delegation_amplification", "child occurrence must be new")
    parent_caps = list(parent.get("capabilities") or [])
    requested = [capability_id(item) for item in (capabilities or [])]
    if parent_caps:
        extra = [item for item in requested if item not in parent_caps]
        if extra:
            raise CredentialError(
                "delegation_amplification",
                f"child capabilities exceed parent: {', '.join(extra)}",
            )
        child_caps = requested or parent_caps
    else:
        child_caps = requested
        if store is not None and child_caps:
            live = live_capability_ids(store, str(parent["agent_id"]), at=now)
            extra = [item for item in child_caps if item not in live]
            if extra:
                raise CredentialError("delegation_amplification", "child capabilities exceed parent grants")
    parent_scope = _as_list(parent.get("scope"))
    child_scope = _as_list(scope) if scope is not None else parent_scope
    if not scope_is_subset(child_scope, parent_scope):
        raise CredentialError("delegation_amplification", "child scope exceeds parent")
    parent_constraints = parent.get("constraints") or {}
    if constraints is None:
        child_constraints = parent_constraints or None
    else:
        child_constraints = normalize_constraints(constraints)
        if not constraints_is_subset(child_constraints, parent_constraints):
            raise CredentialError("delegation_amplification", "child constraints exceed parent")
    parent_exp = str(parent["expires_at"])
    remaining = _seconds_until(now, parent_exp)
    if remaining <= 0:
        raise CredentialError("credential_expired", "parent credential expired")
    child_ttl = remaining if ttl_seconds is None else min(ttl_seconds, remaining)
    if child_ttl <= 0:
        raise CredentialError("delegation_amplification", "child expiry must be <= parent")
    child_aud = audience or str(parent.get("audience") or DEFAULT_AUDIENCE)
    if child_aud != str(parent.get("audience") or DEFAULT_AUDIENCE):
        raise CredentialError("delegation_amplification", "child audience must match parent")
    lineage = list(parent.get("lineage") or [])
    lineage.append(
        {
            "agent_id": str(parent["agent_id"]),
            "jti": str(parent["jti"]),
            "occurrence_id": parent_occ,
        }
    )
    # Parent already bounded the slice. Child sqlite grants are enforced by
    # authorize(), not by copying authority into the child token.
    return issue(
        trust,
        None,
        agent_id=agent_id,
        ttl_seconds=child_ttl,
        occurrence_id=occurrence_id,
        audience=child_aud,
        capabilities=child_caps or None,
        scope=child_scope or None,
        constraints=child_constraints or None,
        policy_version=int(parent["policy_version"]) if parent.get("policy_version") is not None else None,
        at=now,
        lineage=lineage,
        replay=replay,
    )


def _seconds_until(now: str, expires_at: str) -> int:
    start = datetime.fromisoformat(parse_iso(now).replace("Z", "+00:00"))
    end = datetime.fromisoformat(parse_iso(expires_at).replace("Z", "+00:00"))
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    return int((end - start).total_seconds())


def persist_token(root: str | Path, actor: str, token: str) -> Path:
    directory = Path(root) / "credentials"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / slugify(actor)
    path.write_text(token + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def load_token(path: str | Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise CredentialError("missing_credential", f"cannot read {path}") from exc


def credential_allows_tool(store: EntityStore, claims: dict[str, Any], tool: str) -> bool:
    caps = claims.get("capabilities")
    if caps is None:
        return True
    return any(store.capability_allows_tool(str(cap_id), tool) for cap_id in caps)


def credential_allows_target(claims: dict[str, Any], target: str | None) -> bool:
    scopes = _as_list(claims.get("scope"))
    return scope_set_matches(scopes, target)


def credential_allows_arguments(claims: dict[str, Any], arguments: dict[str, Any] | None) -> str | None:
    raw = claims.get("constraints")
    if not raw:
        return None
    return constraints_satisfy(raw, arguments)


def bind_actor(
    claims: dict[str, Any],
    *,
    asserted_actor: str | None,
    occurrence: str | None,
) -> str:
    """Return the bound agent id, or raise on confused-deputy / occurrence mismatch."""
    agent_id = str(claims.get("agent_id") or "")
    if asserted_actor and asserted_actor != agent_id:
        raise CredentialError("confused_deputy", f"{asserted_actor} != {agent_id}")
    bound_occ = str(claims.get("occurrence_id") or "")
    if bound_occ and occurrence and bound_occ != occurrence:
        raise CredentialError("occurrence_mismatch", f"{occurrence} != {bound_occ}")
    return agent_id
