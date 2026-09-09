"""Runtime identity sits *above* the authorization graph.

``AGENTD_ACTOR`` is a **claimed** actor in the current assurance mode. It is
not the Agent. Authenticators produce a ``RuntimePrincipal``; ``authorize()``
receives ``principal.agent_id`` and never talks to the network.

Network-plane interfaces (OAuth, CIMD, A2A Agent Cards, workload identity)
acquire or pin identity material at start/refresh. They are designed here and
not implemented. The local decision plane only verifies already-held material.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Protocol

from control_kernel.credential import (
    DEFAULT_AUDIENCE,
    CredentialError,
    ReplayStore,
    attenuate,
    bind_actor,
    issue,
    verify,
)
from control_kernel.entities import EntityStore
from control_kernel.trust import TrustLog


class Assurance(str, Enum):
    """How strongly the caller is bound to a canonical Agent."""

    LOCAL_TRUSTED = "local_trusted"
    SIGNED_RUNTIME = "signed_runtime"
    FEDERATED = "federated"

    @property
    def level(self) -> int:
        if self is Assurance.LOCAL_TRUSTED:
            return 1
        if self is Assurance.SIGNED_RUNTIME:
            return 2
        if self is Assurance.FEDERATED:
            return 3
        unseen: Assurance = self
        raise AssertionError(f"unhandled assurance: {unseen}")


class IdentityTransportNotImplemented(NotImplementedError):
    """A federated identity transport is designed, not built. Not an allow."""

    def __init__(self, transport: str) -> None:
        self.transport = transport
        super().__init__(
            f"{transport} is a network-plane interface; acquire/discover/pin "
            "outside authorize(), then verify locally. Not implemented."
        )


@dataclass(frozen=True)
class RuntimeRequest:
    """What an authenticator may see. ``claimed_actor`` is not the Agent."""

    claimed_actor: str | None
    occurrence: str | None = None
    credential: str | None = None
    audience: str = DEFAULT_AUDIENCE
    at: str | None = None
    require_signed: bool = False


@dataclass(frozen=True)
class RuntimePrincipal:
    """Bound caller. ``agent_id`` is what ``authorize()`` evaluates."""

    agent_id: str
    assurance: Assurance
    authenticated_by: str
    claimed_actor: str | None = None
    credential_id: str | None = None
    issuer: str | None = None
    occurrence_id: str | None = None
    audience: str | None = None
    capabilities: tuple[str, ...] | None = None
    scope: tuple[str, ...] = ()
    claims: dict[str, Any] | None = field(default=None, compare=False)

    @staticmethod
    def local_trusted(claimed_actor: str) -> RuntimePrincipal:
        actor = claimed_actor.strip()
        if not actor:
            raise CredentialError("missing_actor", "claimed_actor is empty")
        return RuntimePrincipal(
            agent_id=actor,
            assurance=Assurance.LOCAL_TRUSTED,
            authenticated_by="environment",
            claimed_actor=actor,
        )

    def ground_source(self) -> str:
        if self.assurance is Assurance.LOCAL_TRUSTED:
            return "caller"
        if self.assurance is Assurance.SIGNED_RUNTIME:
            return "credential"
        if self.assurance is Assurance.FEDERATED:
            return "federated"
        unseen: Assurance = self.assurance
        raise AssertionError(f"unhandled assurance: {unseen}")

    def as_ground(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "source": self.ground_source(),
            "actor": self.agent_id,
            "claimed_actor": self.claimed_actor,
            "assurance": self.assurance.value,
            "authenticated_by": self.authenticated_by,
            "identity_assurance": self.assurance.level,
        }
        if self.credential_id:
            body["credential_id"] = self.credential_id
        if self.issuer:
            body["issuer"] = self.issuer
        if self.claims:
            body["credential"] = {
                "jti": self.claims.get("jti"),
                "expires_at": self.claims.get("expires_at"),
                "capabilities": self.claims.get("capabilities"),
                "scope": self.claims.get("scope") or [],
            }
        return body


class RuntimeAuthenticator(Protocol):
    def authenticate(self, request: RuntimeRequest) -> RuntimePrincipal:
        """Bind a request to a principal. Local verification only."""


class CredentialVerifier(Protocol):
    def verify_credential(
        self,
        token: str,
        *,
        at: str | None = None,
        audience: str | None = None,
    ) -> dict[str, Any]:
        """Local signature / expiry / audience check. No network."""


class CredentialIssuer(Protocol):
    def issue_credential(
        self,
        *,
        agent_id: str,
        ttl_seconds: int,
        occurrence_id: str | None = None,
        audience: str = DEFAULT_AUDIENCE,
        capabilities: Iterable[str] | None = None,
        scope: Iterable[str] | None = None,
    ) -> str:
        """Project live grants into a signed slice. Not an authority database."""

    def attenuate_credential(
        self,
        parent_token: str,
        *,
        agent_id: str,
        occurrence_id: str,
        ttl_seconds: int | None = None,
        capabilities: Iterable[str] | None = None,
        scope: Iterable[str] | None = None,
    ) -> str:
        """Child ⊆ parent. New occurrence required."""


class ExternalIdentityProvider(Protocol):
    """NETWORK PLANE. Map an external subject onto a canonical Agent id.

    Does not write the ABox. An Agent Card / OAuth subject is a claim; our
    Agent / Authorization graph stays canonical (ADR 0003).
    """

    def resolve(self, subject: str) -> dict[str, Any]: ...

    def to_agent_id(self, claim: dict[str, Any]) -> str: ...


class AgentCardResolver(Protocol):
    """NETWORK PLANE. A2A Agent Card fetch + key pin at trust establishment.

    Cards are discovery claims, not ontology. Verify and cache *before* the
    tool loop. ``authorize()`` only sees a ``RuntimePrincipal``.
    """

    def resolve(self, card_url: str) -> dict[str, Any]: ...

    def pin_key(self, *, kid: str, jku: str | None = None) -> None: ...


class OAuthProvider(Protocol):
    """NETWORK PLANE. OAuth / CIMD credential acquisition at runtime start.

    CIMD identifies an OAuth client via hosted metadata. Useful when agentd
    talks to a remote resource server, not for Claude → local agentd → disk.
    """

    def acquire(self) -> dict[str, Any]: ...


class TrustedLocalAuthenticator:
    """Level 1: claimed_actor is trusted inside the local harness."""

    def authenticate(self, request: RuntimeRequest) -> RuntimePrincipal:
        claimed = (request.claimed_actor or "").strip()
        if not claimed:
            raise CredentialError("missing_actor", "claimed_actor is empty")
        return RuntimePrincipal.local_trusted(claimed)


class SignedRuntimeAuthenticator:
    """Level 2: workspace-signed capability credential. Local verify only."""

    def __init__(
        self,
        trust: TrustLog,
        *,
        audience: str = DEFAULT_AUDIENCE,
        replay: ReplayStore | None = None,
    ) -> None:
        self.trust = trust
        self.audience = audience
        self.replay = replay

    def verify_credential(
        self,
        token: str,
        *,
        at: str | None = None,
        audience: str | None = None,
    ) -> dict[str, Any]:
        return verify(
            self.trust,
            token,
            at=at,
            audience=audience or self.audience,
            replay=self.replay,
        )

    def authenticate(self, request: RuntimeRequest) -> RuntimePrincipal:
        token = (request.credential or "").strip()
        if not token:
            raise CredentialError("missing_credential")
        claims = self.verify_credential(token, at=request.at, audience=request.audience or self.audience)
        occurrence = request.occurrence
        if not occurrence and claims.get("occurrence_id"):
            occurrence = str(claims["occurrence_id"])
        agent_id = bind_actor(
            claims,
            asserted_actor=(request.claimed_actor or "").strip() or None,
            occurrence=occurrence,
        )
        caps = claims.get("capabilities")
        return RuntimePrincipal(
            agent_id=agent_id,
            assurance=Assurance.SIGNED_RUNTIME,
            authenticated_by="ed25519",
            claimed_actor=(request.claimed_actor or "").strip() or None,
            credential_id=str(claims.get("jti") or "") or None,
            issuer=str(claims.get("audience") or self.audience),
            occurrence_id=str(claims["occurrence_id"]) if claims.get("occurrence_id") else None,
            audience=str(claims.get("audience") or self.audience),
            capabilities=tuple(str(item) for item in caps) if isinstance(caps, list) else None,
            scope=tuple(str(item) for item in (claims.get("scope") or [])),
            claims=claims,
        )


class LocalCredentialIssuer:
    """Local issuer: graph → signed slice. Used by ``agentctl runtime``."""

    def __init__(
        self,
        trust: TrustLog,
        store: EntityStore | None,
        *,
        replay: ReplayStore | None = None,
    ) -> None:
        self.trust = trust
        self.store = store
        self.replay = replay

    def issue_credential(
        self,
        *,
        agent_id: str,
        ttl_seconds: int,
        occurrence_id: str | None = None,
        audience: str = DEFAULT_AUDIENCE,
        capabilities: Iterable[str] | None = None,
        scope: Iterable[str] | None = None,
    ) -> str:
        return issue(
            self.trust,
            self.store,
            agent_id=agent_id,
            ttl_seconds=ttl_seconds,
            occurrence_id=occurrence_id,
            audience=audience,
            capabilities=capabilities,
            scope=scope,
            replay=self.replay,
        )

    def attenuate_credential(
        self,
        parent_token: str,
        *,
        agent_id: str,
        occurrence_id: str,
        ttl_seconds: int | None = None,
        capabilities: Iterable[str] | None = None,
        scope: Iterable[str] | None = None,
    ) -> str:
        return attenuate(
            self.trust,
            parent_token,
            agent_id=agent_id,
            occurrence_id=occurrence_id,
            ttl_seconds=ttl_seconds,
            capabilities=capabilities,
            scope=scope,
            store=self.store,
            replay=self.replay,
        )


class FederatedAuthenticator:
    """Level 3 placeholder. Verify already-acquired federated material locally.

    Acquisition (OAuth/CIMD, Agent Card + key, workload attestation) belongs
    on the network plane at start/refresh — never inside ``authorize()``.
    """

    def authenticate(self, request: RuntimeRequest) -> RuntimePrincipal:
        del request
        raise IdentityTransportNotImplemented("federated")


class UnimplementedExternalIdentityProvider:
    def resolve(self, subject: str) -> dict[str, Any]:
        del subject
        raise IdentityTransportNotImplemented("external_identity")

    def to_agent_id(self, claim: dict[str, Any]) -> str:
        del claim
        raise IdentityTransportNotImplemented("external_identity")


class UnimplementedAgentCardResolver:
    def resolve(self, card_url: str) -> dict[str, Any]:
        del card_url
        raise IdentityTransportNotImplemented("a2a")

    def pin_key(self, *, kid: str, jku: str | None = None) -> None:
        del kid, jku
        raise IdentityTransportNotImplemented("a2a")


class UnimplementedOAuthProvider:
    def acquire(self) -> dict[str, Any]:
        raise IdentityTransportNotImplemented("oauth")


class LocalDecisionAuthenticator:
    """Default agentd binder: signed credential if presented, else Level 1."""

    def __init__(
        self,
        trust: TrustLog,
        *,
        audience: str = DEFAULT_AUDIENCE,
        replay: ReplayStore | None = None,
    ) -> None:
        self.local = TrustedLocalAuthenticator()
        self.signed = SignedRuntimeAuthenticator(trust, audience=audience, replay=replay)

    def authenticate(self, request: RuntimeRequest) -> RuntimePrincipal:
        token = (request.credential or "").strip()
        if token:
            return self.signed.authenticate(request)
        if request.require_signed:
            raise CredentialError("missing_credential")
        return self.local.authenticate(request)
