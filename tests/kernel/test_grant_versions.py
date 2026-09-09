from __future__ import annotations

from pathlib import Path

from control_kernel.authorize import authorize
from control_kernel.catalog import list_grants
from control_kernel.workspace import Workspace


def _files(tmp_path: Path) -> tuple[Workspace, str, str, str]:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("files", tools=["read_file"])
    return ws, owner, coder, cap


def test_grant_same_terms_is_idempotent(tmp_path: Path) -> None:
    ws, owner, coder, cap = _files(tmp_path)
    first = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    second = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    assert first == second
    live = [
        row
        for row in list_grants(ws.entities, at=ws.clock.now())
        if row["grant_status"] in {"active", "confirm"}
    ]
    assert len(live) == 1
    assert live[0]["version"] == 1
    assert authorize(ws.entities, coder, "read_file", None, "session:a").allowed is True


def test_grant_different_terms_supersedes_with_version(tmp_path: Path) -> None:
    ws, owner, coder, cap = _files(tmp_path)
    first = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    second = ws.entities.grant(
        principal=coder,
        capability_id=cap,
        grantor=owner,
        scoped_to=["src/"],
    )
    assert first != second
    assert ws.entities.authorization_status(ws.entities.get(first)) == "superseded"
    assert ws.entities.grant_version(second) == 2
    assert ws.entities.get(second).properties.get("supersedes") == first
    assert authorize(ws.entities, coder, "read_file", "src/main.py", "session:a").allowed is True
    assert authorize(ws.entities, coder, "read_file", "docs/readme.md", "session:a").allowed is False


def test_session_and_durable_are_distinct_identities(tmp_path: Path) -> None:
    ws, owner, coder, cap = _files(tmp_path)
    durable = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    session = ws.entities.grant(
        principal=coder,
        capability_id=cap,
        grantor=owner,
        session="session:chat-1",
    )
    assert durable != session
    assert ws.entities.authorization_status(ws.entities.get(durable)) == "active"
    assert ws.entities.lifetime_of(session) == "session"


def test_request_same_terms_returns_existing_pending(tmp_path: Path) -> None:
    ws, owner, coder, cap = _files(tmp_path)
    first = ws.entities.request(principal=coder, capability_id=cap)
    second = ws.entities.request(principal=coder, capability_id=cap)
    assert first == second
    assert ws.entities.authorization_status(ws.entities.get(first)) == "pending"


def test_request_while_active_same_terms_returns_active(tmp_path: Path) -> None:
    ws, owner, coder, cap = _files(tmp_path)
    live = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    again = ws.entities.request(principal=coder, capability_id=cap)
    assert again == live
    assert ws.entities.authorization_status(ws.entities.get(live)) == "active"


def test_request_different_terms_then_approve_supersedes(tmp_path: Path) -> None:
    ws, owner, coder, cap = _files(tmp_path)
    live = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    pending = ws.entities.request(
        principal=coder,
        capability_id=cap,
        constraints={"amount": {"maximum": 100}},
    )
    assert pending != live
    assert ws.entities.authorization_status(ws.entities.get(live)) == "active"
    assert ws.entities.authorization_status(ws.entities.get(pending)) == "pending"
    ws.entities.approve(pending, by=owner)
    assert ws.entities.authorization_status(ws.entities.get(live)) == "superseded"
    assert ws.entities.authorization_status(ws.entities.get(pending)) == "active"
    assert ws.entities.grant_version(pending) == 2


def test_grant_converts_matching_pending(tmp_path: Path) -> None:
    ws, owner, coder, cap = _files(tmp_path)
    pending = ws.entities.request(principal=coder, capability_id=cap)
    granted = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    assert granted == pending
    assert ws.entities.authorization_status(ws.entities.get(granted)) == "active"
