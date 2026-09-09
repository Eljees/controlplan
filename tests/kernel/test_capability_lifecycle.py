from __future__ import annotations

from pathlib import Path

import pytest

from control_kernel.authorize import authorize
from control_kernel.entities import (
    CapabilityExistsError,
    CapabilityExpansionError,
    UnrestrictedShellError,
)
from control_kernel.workspace import Workspace


def _ws(tmp_path: Path) -> Workspace:
    return Workspace(tmp_path / "ws")


def test_create_capability_fails_if_exists(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    ws.entities.create_capability("files", tools=["read_file"])
    with pytest.raises(CapabilityExistsError):
        ws.entities.create_capability("files", tools=["write_file"])


def test_register_identical_tools_is_noop(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    first = ws.entities.register_capability("files", tools=["read_file"])
    version = ws.entities.get(first).properties.get("tools_version")
    again = ws.entities.register_capability("files", tools=["read_file"])
    assert again == first
    assert ws.entities.get(first).properties.get("tools_version") == version


def test_update_without_live_grants_does_not_need_allow_expansion(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    ws.entities.create_capability("files", tools=["read_file"])
    diff = ws.entities.update_capability("files", tools=["read_file", "write_file"])
    assert diff["added"] == ["write_file"]
    assert diff["expands"] is False
    assert diff["tools_version"] == 2


def test_update_that_adds_tools_to_granted_capability_is_expansion(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.create_capability("files", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    with pytest.raises(CapabilityExpansionError) as exc:
        ws.entities.update_capability("files", tools=["read_file", "write_file"])
    assert exc.value.diff["expands"] is True
    assert exc.value.diff["added"] == ["write_file"]
    assert authorize(ws.entities, coder, "write_file", None, "session:a").allowed is False
    diff = ws.entities.update_capability(
        "files",
        tools=["read_file", "write_file"],
        allow_expansion=True,
    )
    assert diff["tools_version"] == 2
    assert authorize(ws.entities, coder, "write_file", None, "session:a").allowed is True


def test_diff_capability_does_not_write(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    cap = ws.entities.create_capability("files", tools=["read_file"])
    before = ws.entities.get(cap).properties.get("tools")
    diff = ws.entities.diff_capability("files", tools=["read_file", "delete_file"])
    assert diff["added"] == ["delete_file"]
    assert ws.entities.get(cap).properties.get("tools") == before


def test_apply_capability_reports_create_update_and_unchanged(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    created = ws.entities.apply_capability("files", tools=["read_file"])
    assert created["action"] == "created"
    assert created["added"] == ["read_file"]
    same = ws.entities.apply_capability("files", tools=["read_file"])
    assert same["action"] == "unchanged"
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    ws.entities.grant(principal=coder, capability_id=created["id"], grantor=owner)
    with pytest.raises(CapabilityExpansionError) as exc:
        ws.entities.apply_capability("files", tools=["read_file", "write_file"])
    assert exc.value.diff["expands"] is True
    updated = ws.entities.apply_capability(
        "files",
        tools=["read_file", "write_file"],
        allow_expansion=True,
    )
    assert updated["action"] == "updated"
    assert updated["added"] == ["write_file"]


def test_update_missing_capability_raises(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    with pytest.raises(KeyError):
        ws.entities.update_capability("missing", tools=["read_file"])


def test_create_unrestricted_bash_requires_explicit_allow(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    with pytest.raises(UnrestrictedShellError) as exc:
        ws.entities.create_capability("shell", tools=["bash"])
    assert exc.value.diff["risk"] == "critical"
    assert exc.value.diff["prefer"] == "bash:<program>"
    assert ws.entities.get("capability:shell") is None
    cap = ws.entities.create_capability(
        "shell", tools=["bash"], allow_unrestricted_shell=True
    )
    assert cap == "capability:shell"
    git = ws.entities.create_capability("git", tools=["bash:git"])
    assert git == "capability:git"


def test_update_that_adds_bare_bash_is_critical(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    ws.entities.create_capability("git", tools=["bash:git"])
    with pytest.raises(UnrestrictedShellError):
        ws.entities.update_capability("git", tools=["bash:git", "bash"])
    diff = ws.entities.update_capability(
        "git",
        tools=["bash:git", "bash"],
        allow_unrestricted_shell=True,
    )
    assert diff["action"] == "updated"
    assert diff["risk"] == "critical"


def test_grant_of_unrestricted_bash_can_be_refused(tmp_path: Path) -> None:
    ws = _ws(tmp_path)
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    shell = ws.entities.register_capability("shell", tools=["bash"])
    git = ws.entities.create_capability("git", tools=["bash:git"])
    with pytest.raises(UnrestrictedShellError):
        ws.entities.grant(
            principal=coder,
            capability_id=shell,
            grantor=owner,
            allow_unrestricted_shell=False,
        )
    ws.entities.grant(principal=coder, capability_id=git, grantor=owner)
    assert authorize(ws.entities, coder, "bash:git", None, "session:a").allowed is True
    assert authorize(ws.entities, coder, "bash", None, "session:a").allowed is False
