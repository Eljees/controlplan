from __future__ import annotations

from pathlib import Path

import pytest

from control_kernel.authorize import authorize
from control_kernel.entities import EntityStore
from control_kernel.ids import Kind

TOOLS = (
    "read_file",
    "write_file",
    "edit_file",
    "bash",
    "customer.read",
    "customer.delete",
    "email.send",
    "db.query",
    "git.commit",
    "browser.navigate",
    "fs.delete",
    "secret.read",
)


def _granted(tmp_path: Path, tools: list[str] | None = None) -> tuple[EntityStore, str, str]:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("pack", tools=tools or ["read_file"])
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    return store, owner, coder


@pytest.mark.parametrize("tool", TOOLS)
def test_closed_default_denies_named_tool(tmp_path: Path, tool: str) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    store.register_capability("pack", tools=["read_file"])
    decision = authorize(store, coder, tool, None, "session:occ-1")
    assert decision.allowed is False
    assert decision.why is None


@pytest.mark.parametrize("tool", TOOLS)
def test_exact_tool_allows_and_returns_why(tmp_path: Path, tool: str) -> None:
    store, owner, coder = _granted(tmp_path, tools=[tool])
    decision = authorize(store, coder, tool, None, "session:occ-1")
    assert decision.allowed is True
    assert decision.why is not None
    assert decision.why.grantor == owner
    assert decision.why.chain[-1] == owner


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("mutator", ("prefix", "suffix", "inner"))
def test_substring_tool_denies(tmp_path: Path, tool: str, mutator: str) -> None:
    store, _owner, coder = _granted(tmp_path, tools=[tool])
    if mutator == "prefix":
        probe = f"x{tool}"
    elif mutator == "suffix":
        probe = f"{tool}x"
    else:
        probe = tool[: max(1, len(tool) // 2)]
        if probe == tool:
            probe = f"{tool}."
    decision = authorize(store, coder, probe, None, "session:occ-1")
    assert decision.allowed is False, probe


@pytest.mark.parametrize("index", range(10))
def test_scoped_missing_and_wrong_target_deny(tmp_path: Path, index: int) -> None:
    store, owner, coder = _granted(tmp_path, tools=["read_file"])
    artifact = f"artifact:repo-{index}"
    # replace unscoped grant
    for auth in store.live_authorizations(coder):
        store.revoke(auth.id, revoked_by=owner)
    store.grant(
        principal=coder,
        capability_id="capability:pack",
        grantor=owner,
        scoped_to=artifact,
    )
    assert authorize(store, coder, "read_file", None, "session:occ-1").allowed is False
    assert (
        authorize(store, coder, "read_file", f"artifact:other-{index}", "session:occ-1").allowed
        is False
    )
    assert authorize(store, coder, "read_file", artifact, "session:occ-1").allowed is True


@pytest.mark.parametrize("tool", TOOLS)
def test_hermes_prefix_is_exact_after_normalize(tmp_path: Path, tool: str) -> None:
    store, _owner, coder = _granted(tmp_path, tools=[tool])
    decision = authorize(store, coder, f"hermes:{tool}", None, "session:occ-1")
    assert decision.allowed is True
    assert decision.tool == tool.lower()


@pytest.mark.parametrize("tool", TOOLS)
def test_empty_capability_never_means_all_tools(tmp_path: Path, tool: str) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("empty", tools=[])
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    decision = authorize(store, coder, tool, None, "session:occ-1")
    assert decision.allowed is False
