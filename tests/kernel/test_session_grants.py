from __future__ import annotations

from pathlib import Path

from control_kernel.authorize import authorize
from control_kernel.catalog import grant_record
from control_kernel.entities import GrantLifecycleError
from control_kernel.workspace import Workspace


def _ws(tmp_path: Path) -> tuple[Workspace, str, str]:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    return ws, owner, coder


def test_session_grant_only_covers_that_chat(tmp_path: Path) -> None:
    ws, owner, coder = _ws(tmp_path)
    cap = ws.entities.register_capability("shell", tools=["bash"])
    ws.entities.grant(
        principal=coder,
        capability_id=cap,
        grantor=owner,
        session="session:chat-1",
    )
    same = authorize(ws.entities, coder, "bash", None, "session:chat-1")
    assert same.allowed is True
    assert same.why is not None
    assert same.why.lifetime == "session"
    assert same.why.session == "session:chat-1"
    other = authorize(ws.entities, coder, "bash", None, "session:chat-2")
    assert other.allowed is False
    assert other.denied_reason == "no_authorization"
    missing = authorize(ws.entities, coder, "bash", None, None)
    assert missing.allowed is False


def test_durable_grant_applies_to_every_chat(tmp_path: Path) -> None:
    ws, owner, coder = _ws(tmp_path)
    cap = ws.entities.register_capability("files", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    assert authorize(ws.entities, coder, "read_file", None, "session:a").allowed is True
    assert authorize(ws.entities, coder, "read_file", None, "session:b").allowed is True


def test_project_policy_outranks_session_widen(tmp_path: Path) -> None:
    ws, owner, coder = _ws(tmp_path)
    files = ws.entities.register_capability("files", tools=["write_file"])
    ws.entities.grant(
        principal=coder,
        capability_id=files,
        grantor=owner,
        scoped_to=["src/**"],
    )
    ws.entities.grant(
        principal=coder,
        capability_id=files,
        grantor=owner,
        session="session:chat-1",
    )
    inside = authorize(ws.entities, coder, "write_file", "src/app.py", "session:chat-1")
    assert inside.allowed is True
    assert inside.why is not None
    assert inside.why.lifetime == "durable"
    outside = authorize(ws.entities, coder, "write_file", "tests/app.py", "session:chat-1")
    assert outside.allowed is False
    assert outside.denied_reason == "no_authorization"


def test_session_can_add_tool_with_no_project_policy(tmp_path: Path) -> None:
    ws, owner, coder = _ws(tmp_path)
    files = ws.entities.register_capability("files", tools=["read_file"])
    shell = ws.entities.register_capability("shell", tools=["bash"])
    ws.entities.grant(principal=coder, capability_id=files, grantor=owner)
    ws.entities.grant(principal=coder, capability_id=shell, grantor=owner, session="abc")
    assert authorize(ws.entities, coder, "read_file", None, "session:abc").allowed is True
    assert authorize(ws.entities, coder, "bash", None, "session:abc").allowed is True
    assert authorize(ws.entities, coder, "bash", None, "session:other").allowed is False


def test_end_session_expires_session_keeps_durable(tmp_path: Path) -> None:
    ws, owner, coder = _ws(tmp_path)
    files = ws.entities.register_capability("files", tools=["read_file"])
    shell = ws.entities.register_capability("shell", tools=["bash"])
    durable = ws.entities.grant(principal=coder, capability_id=files, grantor=owner)
    session = ws.entities.grant(
        principal=coder,
        capability_id=shell,
        grantor=owner,
        session="session:chat-1",
    )
    ended = ws.entities.end_session("session:chat-1", by=owner)
    assert session in ended
    assert durable not in ended
    assert ws.entities.authorization_status(ws.entities.get(session)) == "expired"
    assert authorize(ws.entities, coder, "bash", None, "session:chat-1").allowed is False
    assert authorize(ws.entities, coder, "read_file", None, "session:chat-1").allowed is True


def test_end_session_denies_pending_session_request(tmp_path: Path) -> None:
    ws, owner, coder = _ws(tmp_path)
    cap = ws.entities.register_capability("shell", tools=["bash"])
    pending = ws.entities.request(principal=coder, capability_id=cap, session="session:chat-1")
    ws.entities.end_session("session:chat-1", by=owner)
    assert ws.entities.authorization_status(ws.entities.get(pending)) == "denied"
    try:
        ws.entities.approve(pending, by=owner)
        raise AssertionError("ended session request must not approve")
    except GrantLifecycleError:
        pass


def test_valid_until_is_still_expiry(tmp_path: Path) -> None:
    ws, owner, coder = _ws(tmp_path)
    cap = ws.entities.register_capability("files", tools=["read_file"])
    ws.entities.grant(
        principal=coder,
        capability_id=cap,
        grantor=owner,
        valid_until="2020-01-01T00:00:00+00:00",
    )
    assert authorize(ws.entities, coder, "read_file", None, "session:x").allowed is False


def test_raw_session_id_is_prefixed(tmp_path: Path) -> None:
    ws, owner, coder = _ws(tmp_path)
    cap = ws.entities.register_capability("shell", tools=["bash"])
    auth = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner, session="chat-9")
    row = grant_record(ws.entities, ws.entities.get(auth), at=ws.clock.now())
    assert row["lifetime"] == "session"
    assert row["session"] == "session:chat-9"
