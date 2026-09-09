from __future__ import annotations

from pathlib import Path

import pytest

from agentctl.cli import main
from control_kernel.credential import CredentialError, attenuate, issue, split_token, verify
from control_kernel.runtime_identity import LocalDecisionAuthenticator, RuntimeRequest
from control_kernel.workspace import Workspace


def _workspace(tmp_path: Path) -> Workspace:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    files = ws.entities.register_capability("files", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=files, grantor=owner)
    return ws


def test_crypto_only_verify_ignores_cache(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    token = issue(ws.trust, ws.entities, agent_id="agent:coder")
    claims = verify(ws.trust, token)
    assert claims["jti"]
    assert not ws.replay.contains(str(claims["jti"]))


def test_remint_supersedes_stolen_token(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    stolen = issue(ws.trust, ws.entities, agent_id="agent:coder", replay=ws.replay)
    live = issue(ws.trust, ws.entities, agent_id="agent:coder", replay=ws.replay)
    assert verify(ws.trust, live, replay=ws.replay)["agent_id"] == "agent:coder"
    with pytest.raises(CredentialError) as exc:
        verify(ws.trust, stolen, replay=ws.replay)
    assert exc.value.reason == "credential_replay"
    stolen_jti = split_token(stolen)[0]["jti"]
    live_jti = split_token(live)[0]["jti"]
    assert not ws.replay.contains(stolen_jti)
    assert ws.replay.contains(live_jti)
    assert ws.replay.path.exists()
    assert ws.replay.path.stat().st_mode & 0o777 == 0o600


def test_durable_and_occurrence_are_different_slots(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    durable = issue(ws.trust, ws.entities, agent_id="agent:coder", replay=ws.replay)
    session = issue(
        ws.trust,
        ws.entities,
        agent_id="agent:coder",
        occurrence_id="session:9281",
        replay=ws.replay,
    )
    verify(ws.trust, durable, replay=ws.replay)
    verify(ws.trust, session, replay=ws.replay)
    remint_session = issue(
        ws.trust,
        ws.entities,
        agent_id="agent:coder",
        occurrence_id="session:9281",
        replay=ws.replay,
    )
    verify(ws.trust, remint_session, replay=ws.replay)
    verify(ws.trust, durable, replay=ws.replay)
    with pytest.raises(CredentialError) as exc:
        verify(ws.trust, session, replay=ws.replay)
    assert exc.value.reason == "credential_replay"


def test_attenuate_keeps_parent_jti_live(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    parent = issue(
        ws.trust,
        ws.entities,
        agent_id="agent:coder",
        occurrence_id="occ:parent",
        replay=ws.replay,
    )
    child = attenuate(
        ws.trust,
        parent,
        agent_id="agent:coder",
        occurrence_id="occ:child",
        replay=ws.replay,
    )
    verify(ws.trust, parent, replay=ws.replay)
    verify(ws.trust, child, replay=ws.replay)


def test_revoke_jti_and_actor(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    token = issue(ws.trust, ws.entities, agent_id="agent:coder", replay=ws.replay)
    jti = split_token(token)[0]["jti"]
    assert ws.replay.revoke(jti=jti) == [jti]
    with pytest.raises(CredentialError) as exc:
        verify(ws.trust, token, replay=ws.replay)
    assert exc.value.reason == "credential_replay"
    again = issue(ws.trust, ws.entities, agent_id="agent:coder", replay=ws.replay)
    dropped = ws.replay.revoke(agent_id="agent:coder")
    assert split_token(again)[0]["jti"] in dropped
    with pytest.raises(CredentialError) as missing:
        ws.replay.revoke()
    assert missing.value.reason == "invalid_credential"


def test_authenticator_uses_workspace_replay(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    unregistered = issue(ws.trust, ws.entities, agent_id="agent:coder")
    auth = LocalDecisionAuthenticator(ws.trust, replay=ws.replay)
    with pytest.raises(CredentialError) as exc:
        auth.authenticate(RuntimeRequest(claimed_actor="agent:coder", credential=unregistered))
    assert exc.value.reason == "credential_replay"
    live = issue(ws.trust, ws.entities, agent_id="agent:coder", replay=ws.replay)
    principal = auth.authenticate(RuntimeRequest(claimed_actor="agent:coder", credential=live))
    assert principal.agent_id == "agent:coder"


def test_runtime_cli_remint_and_revoke(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    assert (
        main(
            [
                "--root",
                str(ws.root),
                "runtime",
                "issue",
                "--actor",
                "agent:coder",
                "--out",
                str(first),
            ]
        )
        == 0
    )
    stolen = first.read_text(encoding="utf-8").strip()
    assert (
        main(
            [
                "--root",
                str(ws.root),
                "runtime",
                "issue",
                "--actor",
                "agent:coder",
                "--out",
                str(second),
            ]
        )
        == 0
    )
    live = second.read_text(encoding="utf-8").strip()
    verify(ws.trust, live, replay=ws.replay)
    with pytest.raises(CredentialError) as exc:
        verify(ws.trust, stolen, replay=ws.replay)
    assert exc.value.reason == "credential_replay"
    code = main(["--root", str(ws.root), "runtime", "revoke", "--actor", "coder"])
    assert code == 0
    with pytest.raises(CredentialError) as after:
        verify(ws.trust, live, replay=ws.replay)
    assert after.value.reason == "credential_replay"
