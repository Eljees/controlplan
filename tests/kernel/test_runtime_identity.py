from __future__ import annotations

from pathlib import Path

import pytest

from control_kernel.credential import CredentialError, issue
from control_kernel.runtime_identity import (
    Assurance,
    FederatedAuthenticator,
    IdentityTransportNotImplemented,
    LocalDecisionAuthenticator,
    RuntimePrincipal,
    RuntimeRequest,
    SignedRuntimeAuthenticator,
    TrustedLocalAuthenticator,
    UnimplementedAgentCardResolver,
    UnimplementedExternalIdentityProvider,
    UnimplementedOAuthProvider,
)
from control_kernel.workspace import Workspace


def _workspace(tmp_path: Path) -> Workspace:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("files", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    return ws


def test_claimed_actor_is_not_the_agent() -> None:
    principal = RuntimePrincipal.local_trusted("agent:coder")
    assert principal.agent_id == "agent:coder"
    assert principal.claimed_actor == "agent:coder"
    assert principal.assurance is Assurance.LOCAL_TRUSTED
    assert principal.authenticated_by == "environment"
    assert principal.assurance.level == 1
    assert principal.ground_source() == "caller"
    ground = principal.as_ground()
    assert ground["claimed_actor"] == "agent:coder"
    assert ground["assurance"] == "local_trusted"


def test_local_authenticator_binds_claim(tmp_path: Path) -> None:
    auth = TrustedLocalAuthenticator()
    principal = auth.authenticate(RuntimeRequest(claimed_actor="agent:billing"))
    assert principal.agent_id == "agent:billing"
    assert principal.assurance is Assurance.LOCAL_TRUSTED
    with pytest.raises(CredentialError) as exc:
        auth.authenticate(RuntimeRequest(claimed_actor=""))
    assert exc.value.reason == "missing_actor"


def test_signed_authenticator_wins_over_claimed_actor(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    token = issue(ws.trust, ws.entities, agent_id="agent:coder")
    auth = SignedRuntimeAuthenticator(ws.trust)
    principal = auth.authenticate(
        RuntimeRequest(claimed_actor="agent:coder", credential=token)
    )
    assert principal.assurance is Assurance.SIGNED_RUNTIME
    assert principal.authenticated_by == "ed25519"
    assert principal.agent_id == "agent:coder"
    assert principal.credential_id
    with pytest.raises(CredentialError) as exc:
        auth.authenticate(RuntimeRequest(claimed_actor="agent:billing", credential=token))
    assert exc.value.reason == "confused_deputy"


def test_local_decision_authenticator_levels(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    token = issue(ws.trust, ws.entities, agent_id="agent:coder")
    auth = LocalDecisionAuthenticator(ws.trust)
    local = auth.authenticate(RuntimeRequest(claimed_actor="agent:coder"))
    assert local.assurance is Assurance.LOCAL_TRUSTED
    signed = auth.authenticate(RuntimeRequest(claimed_actor="agent:coder", credential=token))
    assert signed.assurance is Assurance.SIGNED_RUNTIME
    with pytest.raises(CredentialError) as exc:
        auth.authenticate(RuntimeRequest(claimed_actor="agent:coder", require_signed=True))
    assert exc.value.reason == "missing_credential"


def test_federated_transports_are_designed_not_implemented() -> None:
    request = RuntimeRequest(claimed_actor="agent:external-23")
    with pytest.raises(IdentityTransportNotImplemented) as fed:
        FederatedAuthenticator().authenticate(request)
    assert fed.value.transport == "federated"
    with pytest.raises(IdentityTransportNotImplemented) as oauth:
        UnimplementedOAuthProvider().acquire()
    assert oauth.value.transport == "oauth"
    with pytest.raises(IdentityTransportNotImplemented) as card:
        UnimplementedAgentCardResolver().resolve("https://example.test/.well-known/agent.json")
    assert card.value.transport == "a2a"
    with pytest.raises(IdentityTransportNotImplemented) as ext:
        UnimplementedExternalIdentityProvider().resolve("https://issuer.example/sub")
    assert ext.value.transport == "external_identity"


def test_authorize_uses_principal_agent_id_not_the_claim(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    principal = RuntimePrincipal.local_trusted("agent:coder")
    decision = ws.authorize(principal.agent_id, "read_file", None, "session:x")
    assert decision.outcome == "allow"
    billed = RuntimePrincipal.local_trusted("agent:billing")
    denied = ws.authorize(billed.agent_id, "read_file", None, "session:x")
    assert denied.outcome == "deny"
