from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from typing import TYPE_CHECKING, Any, Iterator, Protocol
from uuid import uuid4

from pydantic import BaseModel, Field

from control_kernel.atomic import atomic_write_text
from control_kernel.constraints import (
    ConstraintError,
    dump_constraints,
    load_constraints,
    load_constraints_for_authorize,
    merge_tightest,
)
from control_kernel.ids import Kind, make_id
from control_kernel.scope import scope_set_matches
from control_kernel.time import iso_now, parse_iso
from control_kernel.tool_risk import is_unrestricted_shell, risk_report

if TYPE_CHECKING:
    from control_kernel.authorize import Decision


class _TrustLog(Protocol):
    def append(self, op: str, actor: str, payload: dict[str, Any]) -> dict[str, Any]: ...

_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  properties TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS relationships (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source TEXT NOT NULL,
  predicate TEXT NOT NULL,
  target TEXT NOT NULL,
  properties TEXT NOT NULL DEFAULT '{}'
);
"""


class CorruptStoreError(RuntimeError):
    """Canonical entity graph is unreadable. Fail closed; do not reseed."""


class GrantLifecycleError(ValueError):
    """Illegal grant transition (approve a denied grant, revoke a pending one, …)."""


class PrincipalExistsError(ValueError):
    """``create_user`` / ``create_agent`` when the id already exists."""

    def __init__(self, entity_id: str, *, serves: str = ""):
        self.entity_id = entity_id
        self.serves = serves
        suffix = f" serves={serves}" if serves else ""
        super().__init__(f"{entity_id}{suffix}")


class CapabilityExistsError(ValueError):
    """``create_capability`` when the id already exists."""


class CapabilityExpansionError(ValueError):
    """``update_capability`` would add tools to a capability that already has live grants."""

    def __init__(self, diff: dict[str, Any]):
        self.diff = diff
        added = ",".join(diff.get("added") or []) or "-"
        grants = len(diff.get("live_grants") or [])
        super().__init__(
            f"authority expansion: {diff.get('id')} adds {added} affecting {grants} live grant(s)"
        )


class UnrestrictedShellError(ValueError):
    """Bare ``bash`` (or another unrestricted shell name) is ``risk:critical``."""

    def __init__(self, report: dict[str, Any]):
        self.report = report
        self.diff = report
        tools = ",".join(report.get("unrestricted_shell") or []) or "bash"
        super().__init__(
            f"unrestricted shell is risk:critical ({tools}). prefer bash:<program>"
        )


_BLOCKED_LIVE = frozenset({"pending", "denied", "revoked", "expired", "superseded"})
_AUTHORIZING = frozenset({"active", "confirm"})


def normalize_session_id(value: str) -> str:
    text = (value or "").strip()
    if not text:
        raise GrantLifecycleError("session grant requires a session id")
    return text if ":" in text else f"session:{text}"


def _lifetime_fields(*, session: str | None, durable: bool = False) -> dict[str, str]:
    if durable and session:
        raise GrantLifecycleError("session and durable cannot both be set")
    if session:
        return {"lifetime": "session", "occurrence": normalize_session_id(session)}
    return {"lifetime": "durable", "occurrence": ""}


def _optional_valid_until(value: str | None) -> str:
    if not value:
        return ""
    try:
        return parse_iso(value)
    except ValueError as exc:
        raise GrantLifecycleError(f"invalid valid_until: {value}") from exc


class Entity(BaseModel):
    id: str
    kind: Kind
    label: str
    properties: dict[str, str] = Field(default_factory=dict)


class Edge(BaseModel):
    source: str
    predicate: str
    target: str
    properties: dict[str, str] = Field(default_factory=dict)


class EntityGraph(BaseModel):
    version: str = "0.1"
    entities: dict[str, Entity] = Field(default_factory=dict)
    edges: list[Edge] = Field(default_factory=list)


def policy_digest(graph: EntityGraph) -> str:
    payload = graph.model_dump(mode="json")
    return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


class EntityStore:
    """Canonical ABox. Claims never write here."""

    def __init__(self, path: str | Path, *, trust: _TrustLog | None = None) -> None:
        self.path = Path(path)
        self.trust: _TrustLog | None = trust
        self._graph = EntityGraph()
        self._tx_depth = 0
        self._tx_snapshot: EntityGraph | None = None
        self.policy_epoch = 0
        self.policy_cache: dict[tuple[Any, ...], Decision] = {}
        self.policy_version = 0
        self.loaded_digest = ""
        self.policy_current = True
        if self.path.exists():
            self._load()
            if self.policy_state_path.exists():
                self._apply_policy_state()
            else:
                self._write_policy_state()

    @property
    def policy_state_path(self) -> Path:
        return self.path.with_name("policy-state.json")

    def policy_status(self) -> dict[str, Any]:
        desired = self._read_policy_state_meta()
        desired_version = int((desired or {}).get("version") or self.policy_version)
        desired_digest = str((desired or {}).get("digest") or self.loaded_digest)
        current = bool(self.policy_current and desired_digest == self.loaded_digest)
        return {
            "desired_policy_version": desired_version,
            "runtime_policy_version": self.policy_version,
            "desired_digest": desired_digest,
            "runtime_digest": self.loaded_digest,
            "status": "CURRENT" if current else "STALE",
        }

    def reload(self) -> None:
        """Load desired policy-state (fallback: sqlite) so a sidecar sees CLI mutations."""
        if self._tx_depth:
            return
        if self.policy_state_path.exists():
            if not self._apply_policy_state() and self.path.exists():
                self._load()
                self.policy_current = False
        elif self.path.exists():
            self._load()
            self._write_policy_state()
        self._invalidate_policy_cache()

    def get(self, entity_id: str) -> Entity | None:
        return self._graph.entities.get(entity_id)

    def by_kind(self, kind: Kind) -> list[Entity]:
        return [e for e in self._graph.entities.values() if e.kind == kind]

    def register_agent(self, name: str, *, serves: str | None = None) -> str:
        entity_id = make_id(Kind.AGENT, name)
        self._graph.entities[entity_id] = Entity(
            id=entity_id, kind=Kind.AGENT, label=name
        )
        if serves:
            self._graph.edges.append(
                Edge(source=entity_id, predicate="serves", target=serves)
            )
        self._persist_if_idle()
        self._record("register_agent", {"id": entity_id})
        return entity_id

    def register_user(self, name: str) -> str:
        entity_id = make_id(Kind.USER, name)
        self._graph.entities[entity_id] = Entity(
            id=entity_id, kind=Kind.USER, label=name
        )
        self._persist_if_idle()
        self._record("register_user", {"id": entity_id})
        return entity_id

    def served_user(self, agent_id: str) -> str:
        for edge in self._graph.edges:
            if edge.source == agent_id and edge.predicate == "serves":
                return edge.target
        return ""

    def list_users(self) -> list[dict[str, Any]]:
        rows = [
            {"id": entity.id, "kind": "user", "label": entity.label}
            for entity in self.by_kind(Kind.USER)
        ]
        return sorted(rows, key=lambda row: row["id"])

    def list_agents(self) -> list[dict[str, Any]]:
        rows = [
            {
                "id": entity.id,
                "kind": "agent",
                "label": entity.label,
                "serves": self.served_user(entity.id) or None,
            }
            for entity in self.by_kind(Kind.AGENT)
        ]
        return sorted(rows, key=lambda row: row["id"])

    def create_user(self, name: str) -> str:
        entity_id = name if name.startswith("user:") else make_id(Kind.USER, name)
        if self.get(entity_id) is not None:
            raise PrincipalExistsError(entity_id)
        return self.register_user(entity_id.split(":", 1)[1] if entity_id.startswith("user:") else name)

    def apply_user(self, name: str) -> dict[str, Any]:
        entity_id = name if name.startswith("user:") else make_id(Kind.USER, name)
        if self.get(entity_id) is not None:
            return {"id": entity_id, "action": "unchanged", "kind": "user"}
        created = self.create_user(name)
        return {"id": created, "action": "created", "kind": "user"}

    def create_agent(self, name: str, *, serves: str) -> str:
        entity_id = name if name.startswith("agent:") else make_id(Kind.AGENT, name)
        if self.get(entity_id) is not None:
            raise PrincipalExistsError(entity_id, serves=self.served_user(entity_id))
        user_id = serves if serves.startswith("user:") else make_id(Kind.USER, serves)
        if self.get(user_id) is None:
            raise KeyError(user_id)
        slug = entity_id.split(":", 1)[1] if entity_id.startswith("agent:") else name
        return self.register_agent(slug, serves=user_id)

    def apply_agent(self, name: str, *, serves: str | None = None) -> dict[str, Any]:
        entity_id = name if name.startswith("agent:") else make_id(Kind.AGENT, name)
        existing = self.get(entity_id)
        if existing is None:
            if not serves:
                raise GrantLifecycleError("agent create requires --serves")
            created = self.create_agent(name, serves=serves)
            return {
                "id": created,
                "action": "created",
                "kind": "agent",
                "serves": self.served_user(created) or None,
            }
        current = self.served_user(entity_id)
        if serves:
            want = serves if serves.startswith("user:") else make_id(Kind.USER, serves)
            if want != current:
                raise PrincipalExistsError(entity_id, serves=current)
        return {
            "id": entity_id,
            "action": "unchanged",
            "kind": "agent",
            "serves": current or None,
        }

    def register_capability(self, name: str, *, tools: list[str]) -> str:
        """Create or replace a capability tool list. Identical tools are a no-op."""
        entity_id = name if name.startswith("capability:") else make_id(Kind.CAPABILITY, name)
        label = entity_id.split(":", 1)[1] if entity_id.startswith("capability:") else name
        listed = [self._norm_tool(t) for t in tools]
        existing = self.get(entity_id)
        if existing is not None:
            try:
                prev = json.loads(existing.properties.get("tools") or "[]")
            except json.JSONDecodeError:
                prev = []
            if prev == listed:
                return entity_id
            version = str(int(existing.properties.get("tools_version") or "1") + 1)
        else:
            version = "1"
        self._graph.entities[entity_id] = Entity(
            id=entity_id,
            kind=Kind.CAPABILITY,
            label=label,
            properties={"tools": json.dumps(listed), "tools_version": version},
        )
        self._invalidate_policy_cache()
        self._persist_if_idle()
        self._record(
            "register_capability",
            {"id": entity_id, "tools": listed, "tools_version": version},
        )
        return entity_id

    def create_capability(
        self,
        name: str,
        *,
        tools: list[str],
        allow_unrestricted_shell: bool = False,
    ) -> str:
        entity_id = name if name.startswith("capability:") else make_id(Kind.CAPABILITY, name)
        if self.get(entity_id) is not None:
            raise CapabilityExistsError(entity_id)
        diff = self.diff_capability(entity_id, tools=tools)
        if diff["risk"] == "critical" and not allow_unrestricted_shell:
            raise UnrestrictedShellError(diff)
        return self.register_capability(name, tools=tools)

    def diff_capability(self, name: str, *, tools: list[str]) -> dict[str, Any]:
        entity_id = name if name.startswith("capability:") else make_id(Kind.CAPABILITY, name)
        listed = [self._norm_tool(t) for t in tools]
        existing = self.get(entity_id)
        before: list[str] = []
        version = 0
        if existing is not None:
            try:
                raw = json.loads(existing.properties.get("tools") or "[]")
                before = [str(item) for item in raw] if isinstance(raw, list) else []
            except json.JSONDecodeError:
                before = []
            version = int(existing.properties.get("tools_version") or "1")
        added = sorted(set(listed) - set(before))
        removed = sorted(set(before) - set(listed))
        live: list[dict[str, str]] = []
        if existing is not None:
            at = iso_now()
            for auth in self.by_kind(Kind.AUTHORIZATION):
                if entity_id not in self.granted_capabilities(auth.id):
                    continue
                status = self.authorization_status(auth, at=at)
                if status in {"active", "confirm", "pending"}:
                    live.append(
                        {
                            "id": auth.id,
                            "principal": auth.properties.get("principal") or "",
                            "grant_status": status,
                        }
                    )
        return {
            "id": entity_id,
            "exists": existing is not None,
            "before": before,
            "after": listed,
            "added": added,
            "removed": removed,
            "live_grants": live,
            "tools_version": version,
            "expands": bool(added and live),
            **risk_report(listed),
        }

    def update_capability(
        self,
        name: str,
        *,
        tools: list[str],
        allow_expansion: bool = False,
        allow_unrestricted_shell: bool = False,
    ) -> dict[str, Any]:
        entity_id = name if name.startswith("capability:") else make_id(Kind.CAPABILITY, name)
        if self.get(entity_id) is None:
            raise KeyError(entity_id)
        diff = self.diff_capability(entity_id, tools=tools)
        if any(is_unrestricted_shell(tool) for tool in diff["added"]):
            if not allow_unrestricted_shell:
                raise UnrestrictedShellError(diff)
        if diff["expands"] and not allow_expansion:
            raise CapabilityExpansionError(diff)
        if diff["added"] or diff["removed"]:
            self.register_capability(entity_id, tools=tools)
            cap = self.get(entity_id)
            if cap is not None:
                diff["tools_version"] = int(cap.properties.get("tools_version") or "1")
            diff["action"] = "updated"
        else:
            diff["action"] = "unchanged"
        return diff

    def apply_capability(
        self,
        name: str,
        *,
        tools: list[str],
        allow_expansion: bool = False,
        allow_unrestricted_shell: bool = False,
    ) -> dict[str, Any]:
        """Create if missing, else update. Always returns an impact report."""
        diff = self.diff_capability(name, tools=tools)
        if not diff["exists"]:
            self.create_capability(
                name, tools=tools, allow_unrestricted_shell=allow_unrestricted_shell
            )
            cap = self.get(diff["id"])
            if cap is not None:
                diff["tools_version"] = int(cap.properties.get("tools_version") or "1")
            diff["exists"] = True
            diff["action"] = "created"
            return diff
        return self.update_capability(
            diff["id"],
            tools=tools,
            allow_expansion=allow_expansion,
            allow_unrestricted_shell=allow_unrestricted_shell,
        )

    def grant(
        self,
        *,
        principal: str,
        capability_id: str,
        grantor: str,
        scoped_to: str | list[str] | None = None,
        valid_until: str | None = None,
        valid_from: str | None = None,
        must_confirm: bool = False,
        constraints: dict[str, Any] | None = None,
        session: str | None = None,
        allow_unrestricted_shell: bool = True,
    ) -> str:
        scopes = self._scope_list(scoped_to)
        lifetime = _lifetime_fields(session=session)
        terms = self._grant_terms(
            scopes=scopes,
            must_confirm=must_confirm,
            constraints=constraints,
            valid_until=valid_until,
        )
        live = self._grant_for_identity(
            principal, capability_id, lifetime, statuses=_AUTHORIZING
        )
        if live is not None and self._auth_terms(live) == terms:
            return live.id
        if not allow_unrestricted_shell:
            self._require_unrestricted_shell_ok(capability_id)
        pending = self._grant_for_identity(
            principal, capability_id, lifetime, statuses={"pending"}
        )
        if pending is not None and self._auth_terms(pending, requested=True) == terms:
            self.approve(pending.id, by=grantor)
            return pending.id
        if pending is not None:
            pending.properties["status"] = "denied"
            pending.properties["denied_at"] = iso_now()
            pending.properties["denied_by"] = grantor
        predecessor = live
        version = (self.grant_version(predecessor.id) + 1) if predecessor is not None else 1
        auth_id = self._mint_authorization(
            principal=principal,
            capability_id=capability_id,
            grantor=grantor,
            status="active",
            scopes=scopes,
            must_confirm=must_confirm,
            constraints=constraints,
            requested_constraints=None,
            session=session,
            valid_until=valid_until,
            valid_from=valid_from or iso_now(),
            version=version,
            supersedes=predecessor.id if predecessor is not None else "",
        )
        if predecessor is not None:
            self._mark_superseded(predecessor, by=auth_id)
        self._invalidate_policy_cache()
        self._persist_if_idle()
        self._record(
            "grant",
            {
                "id": auth_id,
                "principal": principal,
                "capability_id": capability_id,
                "grantor": grantor,
                "constraints": dump_constraints(constraints) if constraints else "",
                "lifetime": lifetime["lifetime"],
                "occurrence": lifetime["occurrence"],
                "version": str(version),
                "supersedes": predecessor.id if predecessor is not None else "",
            },
        )
        return auth_id

    def request(
        self,
        *,
        principal: str,
        capability_id: str,
        scoped_to: str | list[str] | None = None,
        must_confirm: bool = False,
        constraints: dict[str, Any] | None = None,
        session: str | None = None,
        valid_until: str | None = None,
    ) -> str:
        """Agent asks for a capability. Not live until ``approve``."""
        if self.get(capability_id) is None:
            raise KeyError(capability_id)
        scopes = self._scope_list(scoped_to)
        lifetime = _lifetime_fields(session=session)
        terms = self._grant_terms(
            scopes=scopes,
            must_confirm=must_confirm,
            constraints=constraints,
            valid_until=valid_until,
        )
        live = self._grant_for_identity(
            principal, capability_id, lifetime, statuses=_AUTHORIZING
        )
        if live is not None and self._auth_terms(live) == terms:
            return live.id
        pending = self._grant_for_identity(
            principal, capability_id, lifetime, statuses={"pending"}
        )
        if pending is not None:
            if self._auth_terms(pending, requested=True) == terms:
                return pending.id
            self._replace_scopes(pending.id, scopes)
            if constraints:
                pending.properties["requested_constraints"] = dump_constraints(constraints)
            else:
                pending.properties.pop("requested_constraints", None)
            pending.properties["must_confirm"] = "true" if must_confirm else ""
            pending.properties["valid_until"] = _optional_valid_until(valid_until)
            if live is not None:
                pending.properties["supersedes"] = live.id
                pending.properties["version"] = str(self.grant_version(live.id) + 1)
            self._invalidate_policy_cache()
            self._persist_if_idle()
            self._record(
                "request",
                {"id": pending.id, "principal": principal, "capability_id": capability_id},
            )
            return pending.id
        version = (self.grant_version(live.id) + 1) if live is not None else 1
        auth_id = self._mint_authorization(
            principal=principal,
            capability_id=capability_id,
            grantor="",
            status="pending",
            scopes=scopes,
            must_confirm=must_confirm,
            constraints=None,
            requested_constraints=constraints,
            session=session,
            valid_until=valid_until,
            valid_from="",
            version=version,
            supersedes=live.id if live is not None else "",
            requested_by=principal,
        )
        self._invalidate_policy_cache()
        self._persist_if_idle()
        self._record(
            "request",
            {
                "id": auth_id,
                "principal": principal,
                "capability_id": capability_id,
                "requested_constraints": dump_constraints(constraints) if constraints else "",
                "lifetime": lifetime["lifetime"],
                "occurrence": lifetime["occurrence"],
                "version": str(version),
            },
        )
        return auth_id

    def approve(
        self,
        authorization_id: str,
        *,
        by: str,
        constraints: dict[str, Any] | None = None,
        session: str | None = None,
        durable: bool = False,
        valid_until: str | None = None,
    ) -> None:
        auth = self._graph.entities.get(authorization_id)
        if auth is None:
            raise KeyError(authorization_id)
        status = self.authorization_status(auth)
        if status == "active":
            return
        if status != "pending":
            raise GrantLifecycleError(f"cannot approve {authorization_id}: grant_status={status}")
        requested = load_constraints(auth.properties.get("requested_constraints") or "")
        server = load_constraints(dump_constraints(constraints)) if constraints else {}
        effective = merge_tightest(requested, server)
        if server:
            auth.properties["server_constraints"] = dump_constraints(server)
        if effective:
            auth.properties["constraints"] = dump_constraints(effective)
        if durable or session:
            auth.properties.update(_lifetime_fields(session=session, durable=durable))
        if valid_until:
            auth.properties["valid_until"] = _optional_valid_until(valid_until)
        auth.properties["status"] = "active"
        auth.properties["valid_from"] = auth.properties.get("valid_from") or iso_now()
        if not self.granted_by(authorization_id):
            self._graph.edges.append(Edge(source=authorization_id, predicate="granted_by", target=by))
        predecessor_id = auth.properties.get("supersedes") or ""
        predecessor = self.get(predecessor_id) if predecessor_id else None
        if predecessor is not None and self.authorization_status(predecessor) in _AUTHORIZING:
            self._mark_superseded(predecessor, by=authorization_id)
        else:
            caps = self.granted_capabilities(authorization_id)
            sibling = self._grant_for_identity(
                auth.properties.get("principal") or "",
                caps[0] if caps else "",
                {
                    "lifetime": self.lifetime_of(authorization_id),
                    "occurrence": self.session_of(authorization_id),
                },
                statuses=_AUTHORIZING,
                exclude=authorization_id,
            )
            if sibling is not None:
                auth.properties["supersedes"] = sibling.id
                auth.properties["version"] = str(self.grant_version(sibling.id) + 1)
                self._mark_superseded(sibling, by=authorization_id)
        self._invalidate_policy_cache()
        self._persist_if_idle()
        self._record("approve", {"id": authorization_id, "grantor": by})

    def deny(self, authorization_id: str, *, by: str) -> None:
        auth = self._graph.entities.get(authorization_id)
        if auth is None:
            raise KeyError(authorization_id)
        status = self.authorization_status(auth)
        if status == "denied":
            return
        if status != "pending":
            raise GrantLifecycleError(f"cannot deny {authorization_id}: grant_status={status}")
        auth.properties["status"] = "denied"
        auth.properties["denied_at"] = iso_now()
        auth.properties["denied_by"] = by
        self._invalidate_policy_cache()
        self._persist_if_idle()
        self._record("deny", {"id": authorization_id, "denied_by": by})

    def revoke(self, authorization_id: str, *, revoked_by: str) -> None:
        auth = self._graph.entities.get(authorization_id)
        if auth is None:
            raise KeyError(authorization_id)
        status = self.authorization_status(auth)
        if status in {"revoked", "superseded"}:
            return
        if status == "pending":
            raise GrantLifecycleError(f"deny {authorization_id} instead of revoke; it was never active")
        if status == "denied":
            raise GrantLifecycleError(f"cannot revoke {authorization_id}: grant_status=denied")
        auth.properties["status"] = "revoked"
        auth.properties["revoked_at"] = iso_now()
        auth.properties["revoked_by"] = revoked_by
        self._invalidate_policy_cache()
        self._persist_if_idle()
        self._record("revoke", {"id": authorization_id, "revoked_by": revoked_by})

    def end_session(self, session: str, *, by: str) -> list[str]:
        """Expire session grants and refuse pending ones for this chat."""
        bound = normalize_session_id(session)
        now = iso_now()
        ended: list[str] = []
        for auth in self.by_kind(Kind.AUTHORIZATION):
            if (auth.properties.get("lifetime") or "durable") != "session":
                continue
            if (auth.properties.get("occurrence") or "") != bound:
                continue
            status = self.authorization_status(auth, at=now)
            if status in {"revoked", "expired", "denied"}:
                continue
            if status == "pending":
                auth.properties["status"] = "denied"
                auth.properties["denied_at"] = now
                auth.properties["denied_by"] = by
            else:
                auth.properties["valid_until"] = now
                auth.properties["session_ended_by"] = by
            ended.append(auth.id)
        if ended:
            self._invalidate_policy_cache()
            self._persist_if_idle()
            self._record("end_session", {"session": bound, "by": by, "ids": ended})
        return ended

    def lifetime_of(self, authorization_id: str) -> str:
        auth = self.get(authorization_id)
        if auth is None:
            return "durable"
        return "session" if auth.properties.get("lifetime") == "session" else "durable"

    def session_of(self, authorization_id: str) -> str:
        auth = self.get(authorization_id)
        if auth is None:
            return ""
        return auth.properties.get("occurrence") or ""

    def session_covers(self, authorization_id: str, occurrence: str | None) -> bool:
        if self.lifetime_of(authorization_id) != "session":
            return True
        bound = self.session_of(authorization_id)
        return bool(bound and occurrence and bound == occurrence)

    def has_durable_policy(self, principal: str, tool: str, *, at: str) -> bool:
        """True when project (durable) policy already speaks for this tool."""
        for auth in self.live_authorizations(principal, at=at):
            if self.lifetime_of(auth.id) == "session":
                continue
            for cap_id in self.granted_capabilities(auth.id):
                if self.capability_allows_tool(cap_id, tool):
                    return True
        return False

    def authorization_status(self, auth: Entity, *, at: str | None = None) -> str:
        if auth.properties.get("revoked_at") or auth.properties.get("status") == "revoked":
            return "revoked"
        status = auth.properties.get("status") or ""
        if status in {"pending", "denied", "superseded"}:
            return status
        when = at or iso_now()
        valid_from = auth.properties.get("valid_from") or ""
        valid_until = auth.properties.get("valid_until") or ""
        if valid_from and valid_from > when:
            return "pending"
        if valid_until and valid_until <= when:
            return "expired"
        if auth.properties.get("must_confirm") == "true":
            return "confirm"
        return "active"

    def relate(
        self,
        source: str,
        predicate: str,
        target: str,
        *,
        properties: dict[str, str] | None = None,
    ) -> None:
        self._graph.edges.append(
            Edge(
                source=source,
                predicate=predicate,
                target=target,
                properties=dict(properties or {}),
            )
        )
        self._invalidate_policy_cache()
        self._persist_if_idle()
        self._record(
            "relate",
            {"source": source, "predicate": predicate, "target": target},
        )

    def delegate(self, actor: str, parent: str, *, occurrence: str) -> None:
        self.relate(
            actor,
            "delegated_by",
            parent,
            properties={"occurrence_id": occurrence},
        )

    def live_authorizations(self, principal: str, *, at: str | None = None) -> list[Entity]:
        now = at or iso_now()
        live: list[Entity] = []
        for entity in self.by_kind(Kind.AUTHORIZATION):
            if entity.properties.get("principal") != principal:
                continue
            if self.authorization_status(entity, at=now) in _BLOCKED_LIVE:
                continue
            valid_from = entity.properties.get("valid_from") or ""
            valid_until = entity.properties.get("valid_until") or ""
            if valid_from and valid_from > now:
                continue
            if valid_until and valid_until <= now:
                continue
            live.append(entity)
        return live

    def live_delegation_parent(self, actor: str, occurrence: str | None) -> str | None:
        if not occurrence:
            return None
        for edge in self._graph.edges:
            if edge.source != actor or edge.predicate != "delegated_by":
                continue
            if edge.properties.get("occurrence_id") == occurrence:
                return edge.target
        return None

    def granted_by(self, authorization_id: str) -> str:
        for edge in self._graph.edges:
            if edge.source == authorization_id and edge.predicate == "granted_by":
                return edge.target
        return ""

    def granted_capabilities(self, authorization_id: str) -> list[str]:
        return [
            edge.target
            for edge in self._graph.edges
            if edge.source == authorization_id and edge.predicate == "grants"
        ]

    def scopes_of(self, authorization_id: str) -> list[str]:
        return [
            edge.target
            for edge in self._graph.edges
            if edge.source == authorization_id and edge.predicate == "scoped_to"
        ]

    def scope_matches(self, authorization_id: str, target: str | None) -> bool:
        """Exact id, ``dir/`` prefix, glob (``src/**``), or negation (``!.env*``)."""
        return scope_set_matches(self.scopes_of(authorization_id), target)

    def constraints_of(self, authorization_id: str) -> dict[str, Any] | str:
        auth = self.get(authorization_id)
        if auth is None:
            return {}
        return load_constraints_for_authorize(auth.properties.get("constraints") or "")

    def requested_constraints_of(self, authorization_id: str) -> dict[str, Any]:
        auth = self.get(authorization_id)
        if auth is None:
            return {}
        raw = auth.properties.get("requested_constraints") or ""
        if not raw:
            return {}
        try:
            return load_constraints(raw)
        except ConstraintError:
            return {}

    def capability_allows_tool(self, capability_id: str, tool: str) -> bool:
        cap = self._graph.entities.get(capability_id)
        if cap is None:
            return False
        try:
            listed = json.loads(cap.properties.get("tools") or "[]")
        except json.JSONDecodeError:
            return False
        if not listed:
            return False
        return tool in listed

    def set_property(self, entity_id: str, key: str, value: str) -> None:
        entity = self._graph.entities.get(entity_id)
        if entity is None:
            raise KeyError(entity_id)
        entity.properties[key] = value
        # Properties like must_confirm / valid_until / tools change decisions.
        self._invalidate_policy_cache()
        self._persist_if_idle()

    def to_compiled(self) -> dict:
        """Compiled ABox for off-path validation and the TypeScript SDK. Not used by authorize()."""
        return json.loads(self._graph.model_dump_json())

    def persist_owl(self) -> Path:
        """Write Turtle beside the SQLite ABox. Off the authorize and persist hot path."""
        self._write_owl()
        return self.path.with_suffix(".ttl")

    def export_snapshot(self, dest: str | Path) -> None:
        path = Path(dest)
        if path.suffix.lower() in {".ttl", ".owl", ".nt"}:
            owl = self.persist_owl()
            if path.resolve() != owl.resolve():
                path.write_text(owl.read_text(encoding="utf-8"), encoding="utf-8")
            return
        path.write_text(self._graph.model_dump_json(indent=2), encoding="utf-8")

    def restore_from(self, snapshot: str | Path) -> None:
        path = Path(snapshot)
        data = path.read_text(encoding="utf-8")
        from control_kernel.ontology import parse_document, validate_compiled

        try:
            if path.suffix.lower() in {".ttl", ".owl", ".nt"}:
                restored = EntityGraph.model_validate(parse_document(data))
            else:
                restored = EntityGraph.model_validate_json(data)
        except Exception as exc:
            raise CorruptStoreError("snapshot is not a valid entity graph") from exc
        compiled = json.loads(restored.model_dump_json())
        violations = validate_compiled(compiled)
        if violations:
            raise CorruptStoreError(
                "snapshot failed ontology validation: "
                + "; ".join(item["message"] for item in violations[:5])
            )
        self._graph = restored
        self._invalidate_policy_cache()
        self._write_sqlite()
        self.persist_owl()
        self._record("restore", {"path": str(snapshot)})

    @contextmanager
    def transaction(self) -> Iterator[None]:
        if self._tx_depth == 0:
            self._tx_snapshot = deepcopy(self._graph)
        self._tx_depth += 1
        try:
            yield
        except Exception:
            if self._tx_snapshot is not None:
                self._graph = self._tx_snapshot
            raise
        else:
            if self._tx_depth == 1:
                self._write_sqlite()
        finally:
            self._tx_depth -= 1
            if self._tx_depth == 0:
                self._tx_snapshot = None

    def close(self) -> None:
        if self._tx_depth == 0:
            self._persist_if_idle()

    def _invalidate_policy_cache(self) -> None:
        self.policy_epoch += 1
        self.policy_cache.clear()

    def grant_version(self, authorization_id: str) -> int:
        auth = self.get(authorization_id)
        if auth is None:
            return 1
        try:
            return max(1, int(auth.properties.get("version") or "1"))
        except ValueError:
            return 1

    def _scope_list(self, scoped_to: str | list[str] | None) -> list[str]:
        raw = [scoped_to] if isinstance(scoped_to, str) else list(scoped_to or [])
        return [scope for scope in raw if scope]

    def _grant_terms(
        self,
        *,
        scopes: list[str],
        must_confirm: bool,
        constraints: dict[str, Any] | None,
        valid_until: str | None,
    ) -> tuple[tuple[str, ...], bool, str, str]:
        dumped = dump_constraints(constraints) if constraints else ""
        return (
            tuple(sorted(scopes)),
            bool(must_confirm),
            dumped,
            _optional_valid_until(valid_until),
        )

    def _auth_terms(self, auth: Entity, *, requested: bool = False) -> tuple[tuple[str, ...], bool, str, str]:
        raw = (
            auth.properties.get("requested_constraints") or ""
            if requested
            else auth.properties.get("constraints") or ""
        )
        dumped = ""
        if raw:
            try:
                dumped = dump_constraints(load_constraints(raw))
            except ConstraintError:
                dumped = raw
        return (
            tuple(sorted(self.scopes_of(auth.id))),
            auth.properties.get("must_confirm") == "true",
            dumped,
            auth.properties.get("valid_until") or "",
        )

    def _grant_for_identity(
        self,
        principal: str,
        capability_id: str,
        lifetime: dict[str, str],
        *,
        statuses: set[str],
        exclude: str = "",
    ) -> Entity | None:
        want_life = lifetime.get("lifetime") or "durable"
        want_occ = lifetime.get("occurrence") or ""
        for auth in self.by_kind(Kind.AUTHORIZATION):
            if exclude and auth.id == exclude:
                continue
            if (auth.properties.get("principal") or "") != principal:
                continue
            if capability_id not in self.granted_capabilities(auth.id):
                continue
            if self.lifetime_of(auth.id) != want_life:
                continue
            if self.session_of(auth.id) != want_occ:
                continue
            if self.authorization_status(auth) in statuses:
                return auth
        return None

    def _replace_scopes(self, authorization_id: str, scopes: list[str]) -> None:
        self._graph.edges = [
            edge
            for edge in self._graph.edges
            if not (edge.source == authorization_id and edge.predicate == "scoped_to")
        ]
        for scope in scopes:
            self._graph.edges.append(
                Edge(source=authorization_id, predicate="scoped_to", target=scope)
            )

    def _mark_superseded(self, auth: Entity, *, by: str) -> None:
        auth.properties["status"] = "superseded"
        auth.properties["superseded_at"] = iso_now()
        auth.properties["superseded_by"] = by

    def _mint_authorization(
        self,
        *,
        principal: str,
        capability_id: str,
        grantor: str,
        status: str,
        scopes: list[str],
        must_confirm: bool,
        constraints: dict[str, Any] | None,
        requested_constraints: dict[str, Any] | None,
        session: str | None,
        valid_until: str | None,
        valid_from: str,
        version: int,
        supersedes: str,
        requested_by: str = "",
    ) -> str:
        auth_id = f"authorization:{uuid4().hex[:12]}"
        properties = {
            "principal": principal,
            "status": status,
            "valid_from": valid_from,
            "valid_until": _optional_valid_until(valid_until),
            "revoked_at": "",
            "revoked_by": "",
            "must_confirm": "true" if must_confirm else "",
            "version": str(version),
            "supersedes": supersedes,
            **_lifetime_fields(session=session),
        }
        if requested_by:
            properties["requested_by"] = requested_by
        if constraints:
            properties["constraints"] = dump_constraints(constraints)
        if requested_constraints:
            properties["requested_constraints"] = dump_constraints(requested_constraints)
        self._graph.entities[auth_id] = Entity(
            id=auth_id,
            kind=Kind.AUTHORIZATION,
            label=auth_id,
            properties=properties,
        )
        self._graph.edges.append(Edge(source=auth_id, predicate="grants", target=capability_id))
        if grantor:
            self._graph.edges.append(Edge(source=auth_id, predicate="granted_by", target=grantor))
        for scope in scopes:
            self._graph.edges.append(Edge(source=auth_id, predicate="scoped_to", target=scope))
        return auth_id

    def _capability_tools(self, capability_id: str) -> list[str]:
        cap = self.get(capability_id)
        if cap is None:
            return []
        try:
            raw = json.loads(cap.properties.get("tools") or "[]")
        except json.JSONDecodeError:
            return []
        return [str(item) for item in raw] if isinstance(raw, list) else []

    def _require_unrestricted_shell_ok(self, capability_id: str) -> None:
        report = risk_report(self._capability_tools(capability_id))
        if report["risk"] == "critical":
            raise UnrestrictedShellError(
                {"id": capability_id, "action": "refused", **report}
            )

    @staticmethod
    def _norm_tool(tool_name: str) -> str:
        name = tool_name.strip()
        if name.lower().startswith("hermes:"):
            name = name.split(":", 1)[1]
        return name.lower()

    def _persist_if_idle(self) -> None:
        if self._tx_depth == 0:
            self._write_sqlite()

    def _record(self, op: str, payload: dict) -> None:
        if self.trust is None:
            return
        self.trust.append(
            op, str(payload.get("grantor") or payload.get("id") or "system"), payload
        )

    def _load(self) -> None:
        try:
            conn = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)
            try:
                rows = conn.execute(
                    "SELECT id, kind, label, properties FROM entities"
                ).fetchall()
                edges = conn.execute(
                    "SELECT source, predicate, target, properties FROM relationships"
                ).fetchall()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            self._quarantine()
            raise CorruptStoreError(
                f"canonical store unreadable: {self.path}"
            ) from exc
        graph = EntityGraph()
        for entity_id, kind, label, properties in rows:
            graph.entities[entity_id] = Entity(
                id=entity_id,
                kind=Kind(kind),
                label=label,
                properties=json.loads(properties),
            )
        for source, predicate, target, properties in edges:
            graph.edges.append(
                Edge(
                    source=source,
                    predicate=predicate,
                    target=target,
                    properties=json.loads(properties),
                )
            )
        self._graph = graph
        self.loaded_digest = policy_digest(graph)

    def _write_policy_state(self) -> None:
        digest = policy_digest(self._graph)
        self.policy_version += 1
        body = {
            "version": self.policy_version,
            "digest": digest,
            "graph": json.loads(self._graph.model_dump_json()),
        }
        atomic_write_text(
            self.policy_state_path,
            json.dumps(body, sort_keys=True) + "\n",
            mode=None,
        )
        self.loaded_digest = digest
        self.policy_current = True

    def _read_policy_state_meta(self) -> dict[str, Any] | None:
        path = self.policy_state_path
        if not path.exists():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict):
            return None
        return {"version": raw.get("version"), "digest": raw.get("digest")}

    def _apply_policy_state(self) -> bool:
        path = self.policy_state_path
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            graph = EntityGraph.model_validate(raw["graph"])
        except (OSError, KeyError, json.JSONDecodeError, ValueError, TypeError):
            self.policy_current = False
            return False
        digest = policy_digest(graph)
        if digest != str(raw.get("digest") or ""):
            self.policy_current = False
            return False
        self._graph = graph
        self.policy_version = int(raw.get("version") or 0)
        self.loaded_digest = digest
        self.policy_current = True
        return True

    def _write_sqlite(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        if tmp.exists():
            tmp.unlink()
        conn = sqlite3.connect(tmp)
        try:
            conn.executescript(_SQLITE_SCHEMA)
            for entity in self._graph.entities.values():
                conn.execute(
                    "INSERT INTO entities (id, kind, label, properties) VALUES (?, ?, ?, ?)",
                    (
                        entity.id,
                        entity.kind.value,
                        entity.label,
                        json.dumps(entity.properties, sort_keys=True),
                    ),
                )
            for edge in self._graph.edges:
                conn.execute(
                    "INSERT INTO relationships (source, predicate, target, properties) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        edge.source,
                        edge.predicate,
                        edge.target,
                        json.dumps(edge.properties, sort_keys=True),
                    ),
                )
            conn.commit()
        finally:
            conn.close()
        tmp.replace(self.path)
        self._write_policy_state()

    def _write_owl(self) -> None:
        from control_kernel.ontology import emit_document

        owl = self.path.with_suffix(".ttl")
        tmp = owl.with_name(owl.name + ".tmp")
        tmp.write_text(emit_document(self.to_compiled()), encoding="utf-8")
        tmp.replace(owl)

    def _quarantine(self) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = self.path.with_name(f"{self.path.name}.corrupt.{stamp}")
        self.path.replace(dest)
