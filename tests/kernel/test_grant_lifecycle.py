from __future__ import annotations

from pathlib import Path

from control_kernel.authorize import authorize
from control_kernel.catalog import describe_capability
from control_kernel.entities import GrantLifecycleError
from control_kernel.workspace import Workspace


def _shell(tmp_path: Path) -> tuple[Workspace, str, str, str]:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("shell", tools=["bash"])
    return ws, owner, coder, cap


def test_request_is_not_live_until_approve(tmp_path: Path) -> None:
    ws, owner, coder, cap = _shell(tmp_path)
    auth = ws.entities.request(principal=coder, capability_id=cap)
    assert ws.entities.authorization_status(ws.entities.get(auth)) == "pending"
    denied = authorize(ws.entities, coder, "bash", None, "session:occ-1")
    assert denied.allowed is False
    row = describe_capability(ws.entities, cap, at=ws.clock.now())
    assert row is not None
    assert row["grant_status"] == "pending"
    ws.entities.approve(auth, by=owner)
    allowed = authorize(ws.entities, coder, "bash", None, "session:occ-1")
    assert allowed.allowed is True
    assert allowed.why is not None
    assert allowed.why.grantor == owner


def test_deny_is_explicit_and_never_live(tmp_path: Path) -> None:
    ws, owner, coder, cap = _shell(tmp_path)
    auth = ws.entities.request(principal=coder, capability_id=cap)
    ws.entities.deny(auth, by=owner)
    assert ws.entities.authorization_status(ws.entities.get(auth)) == "denied"
    assert authorize(ws.entities, coder, "bash", None, "session:occ-1").allowed is False
    row = describe_capability(ws.entities, cap, at=ws.clock.now())
    assert row is not None
    assert row["grant_status"] == "denied"
    try:
        ws.entities.approve(auth, by=owner)
        raise AssertionError("denied grant must not approve")
    except GrantLifecycleError:
        pass


def test_revoke_only_after_active(tmp_path: Path) -> None:
    ws, owner, coder, cap = _shell(tmp_path)
    pending = ws.entities.request(principal=coder, capability_id=cap)
    try:
        ws.entities.revoke(pending, revoked_by=owner)
        raise AssertionError("pending must be denied, not revoked")
    except GrantLifecycleError:
        pass
    active = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    ws.entities.revoke(active, revoked_by=owner)
    assert ws.entities.authorization_status(ws.entities.get(active)) == "revoked"
    assert authorize(ws.entities, coder, "bash", None, "session:occ-1").allowed is False
