from __future__ import annotations

from pathlib import Path
from typing import Any

from control_kernel.authorize import Decision, authorize
from control_kernel.catalog import (
    describe_capability as catalog_describe,
    list_capabilities as catalog_list,
    list_grants as catalog_list_grants,
)
from control_kernel.claims import ClaimStore
from control_kernel.entities import EntityStore
from control_kernel.ids import Kind
from control_kernel.records import RecordStore
from control_kernel.replay import ReplayCache
from control_kernel.time import PolicyClock
from control_kernel.trust import TrustLog


class Workspace:
    """Local control-plane root: entities, claims, signed log, policy time."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.trust = TrustLog(self.root / "trust")
        self.clock = PolicyClock(self.root / "clock")
        self.entities = EntityStore(
            self.root / "entities.sqlite",
            trust=self.trust,
        )
        self.claims = ClaimStore(self.root / "claims.sqlite")
        self.records = RecordStore(self.root / "records.sqlite")
        self.replay = ReplayCache(self.root / "credentials" / "replay.json")
        self.provenance_path = self.root / "provenance.jsonl"
        self._projected_epoch: int | None = None

    def authorize(
        self,
        actor: str,
        tool: str,
        target: str | None,
        occurrence: str | None,
        *,
        arguments: dict[str, Any] | None = None,
    ) -> Decision:
        # Full chain verification on every decision. An in-place tamper keeps the
        # same seq, so this is deliberately not cached.
        self.trust.verify()
        status = self.sync_policy()
        if status["status"] == "STALE":
            return Decision(
                allowed=False,
                actor=actor,
                tool=tool,
                target=target,
                occurrence=occurrence,
                denied_reason="stale_policy",
                why=None,
                outcome="deny",
            )
        at = self.clock.now()
        decision = authorize(
            self.entities,
            actor,
            tool,
            target,
            occurrence,
            at=at,
            arguments=arguments,
        )
        self.records.append_decision(decision, at=at)
        self._project_if_stale()
        return decision

    def sync_policy(self) -> dict[str, Any]:
        """Reload desired policy-state. Status is CURRENT or STALE."""
        self.entities.reload()
        return self.entities.policy_status()

    def project(self) -> None:
        self.records.project_from_entities(self.entities)
        self._projected_epoch = self.entities.policy_epoch

    def _project_if_stale(self) -> None:
        """Re-project authorizations only when the entity graph changed."""
        if self._projected_epoch != self.entities.policy_epoch:
            self.project()

    def agents(self) -> list:
        return self.entities.by_kind(Kind.AGENT)

    def users(self) -> list:
        return self.entities.by_kind(Kind.USER)

    def grants(self) -> list:
        return self.entities.by_kind(Kind.AUTHORIZATION)

    def capabilities(self) -> list:
        return self.entities.by_kind(Kind.CAPABILITY)

    def capability_catalog(self) -> list[dict]:
        self.entities.reload()
        return catalog_list(self.entities, at=self.clock.now())

    def grant_catalog(self) -> list[dict]:
        self.entities.reload()
        return catalog_list_grants(self.entities, at=self.clock.now())

    def describe_capability(self, capability_id: str) -> dict | None:
        self.entities.reload()
        return catalog_describe(self.entities, capability_id, at=self.clock.now())
