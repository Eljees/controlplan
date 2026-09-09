from __future__ import annotations

from pathlib import Path

import pytest

from control_kernel.entities import GrantLifecycleError, PrincipalExistsError
from control_kernel.workspace import Workspace


def _ws(tmp_path: Path) -> Workspace:
    return Workspace(tmp_path / "ws")


def test_create_user_and_agent(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    owner = ws.entities.create_user("owner")
    assert owner == "user:owner"
    coder = ws.entities.create_agent("coder", serves="owner")
    assert coder == "agent:coder"
    assert ws.entities.served_user(coder) == "user:owner"
    with pytest.raises(PrincipalExistsError):
        ws.entities.create_user("owner")
    with pytest.raises(PrincipalExistsError):
        ws.entities.create_agent("coder", serves="user:owner")
    with pytest.raises(KeyError):
        ws.entities.create_agent("orphan", serves="user:missing")


def test_apply_user_and_agent_are_idempotent(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    first = ws.entities.apply_user("owner")
    assert first["action"] == "created"
    again = ws.entities.apply_user("user:owner")
    assert again["action"] == "unchanged"
    assert again["id"] == first["id"]
    created = ws.entities.apply_agent("coder", serves="owner")
    assert created["action"] == "created"
    assert created["serves"] == "user:owner"
    same = ws.entities.apply_agent("coder", serves="user:owner")
    assert same["action"] == "unchanged"


def test_apply_agent_requires_serves_when_missing(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    ws.entities.create_user("owner")
    with pytest.raises(GrantLifecycleError):
        ws.entities.apply_agent("coder")
    ws.entities.create_agent("coder", serves="user:owner")
    ws.entities.create_user("other")
    with pytest.raises(PrincipalExistsError) as exc:
        ws.entities.apply_agent("coder", serves="user:other")
    assert exc.value.serves == "user:owner"
    unchanged = ws.entities.apply_agent("coder")
    assert unchanged["action"] == "unchanged"


def test_list_users_and_agents(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    ws.entities.create_user("owner")
    ws.entities.create_agent("coder", serves="user:owner")
    assert [row["id"] for row in ws.entities.list_users()] == ["user:owner"]
    agents = ws.entities.list_agents()
    assert agents[0]["id"] == "agent:coder"
    assert agents[0]["serves"] == "user:owner"
