from __future__ import annotations

from pathlib import Path

import pytest

from agentctl.cli import main
from control_kernel.credential import (
    CredentialError,
    attenuate,
    issue,
    parse_ttl,
    verify,
)
from control_kernel.workspace import Workspace


def _workspace(tmp_path: Path) -> Workspace:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    files = ws.entities.register_capability("files", tools=["read_file", "write_file"])
    tests = ws.entities.register_capability("tests", tools=["tests.run"])
    ws.entities.grant(principal=coder, capability_id=files, grantor=owner)
    ws.entities.grant(principal=coder, capability_id=tests, grantor=owner)
    return ws


def test_parse_ttl() -> None:
    assert parse_ttl("60") == 60
    assert parse_ttl("10m") == 600
    assert parse_ttl("2h") == 7200
    assert parse_ttl("1d") == 86400
    with pytest.raises(CredentialError) as exc:
        parse_ttl("nope")
    assert exc.value.reason == "invalid_ttl"


def test_issue_snapshots_live_grants_and_refuses_ungranted(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    token = issue(ws.trust, ws.entities, agent_id="agent:coder", ttl_seconds=600)
    claims = verify(ws.trust, token)
    assert claims["agent_id"] == "agent:coder"
    assert set(claims["capabilities"]) == {"capability:files", "capability:tests"}
    assert claims["audience"] == "agentd://local"
    with pytest.raises(CredentialError) as exc:
        issue(
            ws.trust,
            ws.entities,
            agent_id="agent:coder",
            capabilities=["capability:refund.create"],
        )
    assert exc.value.reason == "delegation_amplification"


def test_expired_and_wrong_audience_fail_closed(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    token = issue(
        ws.trust,
        ws.entities,
        agent_id="agent:coder",
        ttl_seconds=60,
        at="2026-01-01T00:00:00+00:00",
        audience="agentd://runtime-72",
    )
    with pytest.raises(CredentialError) as exc:
        verify(ws.trust, token, at="2026-01-01T00:02:00+00:00", audience="agentd://runtime-72")
    assert exc.value.reason == "credential_expired"
    fresh = issue(ws.trust, ws.entities, agent_id="agent:coder", audience="agentd://runtime-72")
    with pytest.raises(CredentialError) as exc:
        verify(ws.trust, fresh, audience="agentd://local")
    assert exc.value.reason == "audience_mismatch"


def test_attenuate_cannot_amplify(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    parent = issue(
        ws.trust,
        ws.entities,
        agent_id="agent:coder",
        capabilities=["capability:files", "capability:tests"],
        ttl_seconds=600,
        occurrence_id="occ:9281",
        scope=["src/"],
    )
    child = attenuate(
        ws.trust,
        parent,
        agent_id="agent:coder",
        occurrence_id="child-occ:9282",
        capabilities=["capability:tests"],
        scope=["src/app.py"],
        ttl_seconds=180,
    )
    claims = verify(ws.trust, child)
    assert claims["capabilities"] == ["capability:tests"]
    assert claims["scope"] == ["src/app.py"]
    assert claims["occurrence_id"] == "child-occ:9282"
    assert claims["lineage"][0]["jti"]
    with pytest.raises(CredentialError) as extra:
        attenuate(
            ws.trust,
            parent,
            agent_id="agent:coder",
            occurrence_id="child-occ:9283",
            capabilities=["capability:files", "capability:refund.create"],
        )
    assert extra.value.reason == "delegation_amplification"
    with pytest.raises(CredentialError) as occ:
        attenuate(
            ws.trust,
            parent,
            agent_id="agent:coder",
            occurrence_id="occ:9281",
            capabilities=["capability:tests"],
        )
    assert occ.value.reason == "delegation_amplification"
    with pytest.raises(CredentialError) as scope:
        attenuate(
            ws.trust,
            parent,
            agent_id="agent:coder",
            occurrence_id="child-occ:9284",
            scope=["/etc/"],
        )
    assert scope.value.reason == "delegation_amplification"


def test_issue_stamps_policy_version_and_revoke_still_wins(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    token = issue(ws.trust, ws.entities, agent_id="agent:coder")
    claims = verify(ws.trust, token)
    assert claims["policy_version"] == ws.entities.policy_version
    for auth in ws.entities.live_authorizations("agent:coder"):
        if "capability:files" in ws.entities.granted_capabilities(auth.id):
            ws.entities.revoke(auth.id, revoked_by="user:owner")
    later = verify(ws.trust, token)
    assert later["policy_version"] == claims["policy_version"]
    assert later["policy_version"] != ws.entities.policy_version
    decision = ws.authorize("agent:coder", "read_file", None, "session:x")
    assert decision.outcome == "deny"


def test_attenuate_cannot_loosen_constraints(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    parent = issue(
        ws.trust,
        ws.entities,
        agent_id="agent:coder",
        constraints={"amount": {"maximum": 500}},
        occurrence_id="occ:pay",
    )
    child = attenuate(
        ws.trust,
        parent,
        agent_id="agent:coder",
        occurrence_id="occ:pay-child",
        constraints={"amount": {"maximum": 100}},
    )
    assert verify(ws.trust, child)["constraints"] == {"amount": {"maximum": 100}}
    with pytest.raises(CredentialError) as exc:
        attenuate(
            ws.trust,
            parent,
            agent_id="agent:coder",
            occurrence_id="occ:pay-wide",
            constraints={"amount": {"maximum": 5000}},
        )
    assert exc.value.reason == "delegation_amplification"


def test_credential_does_not_replace_revoked_grant(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    token = issue(
        ws.trust,
        ws.entities,
        agent_id="agent:coder",
        capabilities=["capability:files"],
    )
    for auth in ws.entities.live_authorizations("agent:coder"):
        if "capability:files" in ws.entities.granted_capabilities(auth.id):
            ws.entities.revoke(auth.id, revoked_by="user:owner")
    decision = ws.authorize("agent:coder", "read_file", None, "session:x")
    assert decision.outcome == "deny"
    claims = verify(ws.trust, token)
    assert "capability:files" in claims["capabilities"]


def test_runtime_issue_cli_writes_token(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    out = tmp_path / "cred.txt"
    code = main(
        [
            "--root",
            str(ws.root),
            "runtime",
            "issue",
            "--actor",
            "agent:coder",
            "--ttl",
            "10m",
            "--capability",
            "files",
            "--out",
            str(out),
        ]
    )
    assert code == 0
    token = out.read_text(encoding="utf-8").strip()
    assert token.startswith("acp1.")
    claims = verify(ws.trust, token)
    assert claims["capabilities"] == ["capability:files"]
