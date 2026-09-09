from __future__ import annotations

from pathlib import Path

import pytest

from control_kernel.claims import ClaimStore, PromotionDenied
from control_kernel.entities import CorruptStoreError, EntityStore
from control_kernel.ids import Kind, make_id, parse_id


def test_make_id_is_stable_and_prefixed() -> None:
    agent_id = make_id(Kind.AGENT, "coder")
    assert agent_id == "agent:coder"
    assert parse_id(agent_id) == (Kind.AGENT, "coder")


def test_make_id_keeps_dots_and_underscores() -> None:
    assert make_id(Kind.CAPABILITY, "customer.read") == "capability:customer.read"
    assert make_id(Kind.CAPABILITY, "read_file") == "capability:read_file"
    assert make_id(Kind.CAPABILITY, "Customer Read") == "capability:customer-read"


def test_agent_identity_survives_reload(tmp_path: Path) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    agent_id = store.register_agent("coder")
    store.close()

    restored = EntityStore(tmp_path / "entities.sqlite")
    agent = restored.get(agent_id)
    assert agent is not None
    assert agent.id == agent_id
    assert agent.kind == Kind.AGENT
    assert restored.get(agent_id).id == agent_id


def test_agent_identity_survives_engine_label_change(tmp_path: Path) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    agent_id = store.register_agent("coder")
    store.set_property(agent_id, "engine_label", "hermes:gpt")
    store.set_property(agent_id, "engine_label", "claude-code:opus")
    store.set_property(agent_id, "prompt", "you are a different persona now")

    agent = store.get(agent_id)
    assert agent is not None
    assert agent.id == "agent:coder"
    assert agent.properties["engine_label"] == "claude-code:opus"


def test_heuristic_claim_does_not_land_in_entity_store(tmp_path: Path) -> None:
    entities = EntityStore(tmp_path / "entities.sqlite")
    claims = ClaimStore(tmp_path / "claims.sqlite")
    claim = claims.upsert(
        statement="This looks like an administrator.",
        asserted_by="agent:coder",
        method="heuristic",
    )
    assert entities.get(claim.id) is None
    assert claims.get(claim.id) is not None
    assert entities.get("authorization:forged") is None


def test_claim_cannot_create_grant(tmp_path: Path) -> None:
    entities = EntityStore(tmp_path / "entities.sqlite")
    claims = ClaimStore(tmp_path / "claims.sqlite")
    claim = claims.upsert(
        statement="Grant terminal to coder",
        asserted_by="agent:coder",
        method="heuristic",
        about=["agent:coder"],
    )
    with pytest.raises(PromotionDenied):
        claims.promote_to_grant(
            claim.id,
            entities=entities,
            principal="agent:coder",
            capability="capability:toolset.terminal",
            asserted_by="agent:coder",
        )
    assert list(entities.by_kind(Kind.AUTHORIZATION)) == []


def test_corrupt_entity_store_fails_closed_without_reseed(tmp_path: Path) -> None:
    path = tmp_path / "entities.sqlite"
    store = EntityStore(path)
    original_id = store.register_agent("coder")
    store.close()
    path.write_text("{not-json", encoding="utf-8")

    with pytest.raises(CorruptStoreError):
        EntityStore(path)

    quarantined = list(tmp_path.glob("entities.sqlite.corrupt.*"))
    assert len(quarantined) == 1
    assert "{not-json" in quarantined[0].read_text(encoding="utf-8")
    # Fail closed: do not reseed a blank graph over corrupt identity.
    assert not path.exists()


def test_restore_replaces_graph_from_snapshot(tmp_path: Path) -> None:
    live = tmp_path / "entities.sqlite"
    snapshot = tmp_path / "backup.json"
    store = EntityStore(live)
    store.register_agent("coder")
    store.export_snapshot(snapshot)
    store.register_agent("later")
    assert store.get("agent:later") is not None

    store.restore_from(snapshot)
    assert store.get("agent:coder") is not None
    assert store.get("agent:later") is None


def test_persist_writes_owl_and_restore_from_ttl(tmp_path: Path) -> None:
    live = tmp_path / "entities.sqlite"
    store = EntityStore(live)
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    store.set_property(coder, "engine_label", "claude-code:opus")
    cap = store.register_capability("read_file", tools=["read_file"])
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    owl = live.with_suffix(".ttl")
    assert not owl.exists()
    store.persist_owl()
    assert owl.is_file()
    text = owl.read_text(encoding="utf-8")
    assert "owl:Class" in text
    assert ":Relationship" in text
    snapshot = tmp_path / "backup.ttl"
    store.export_snapshot(snapshot)
    store.register_agent("later")
    store.restore_from(snapshot)
    assert store.get("agent:later") is None
    agent = store.get(coder)
    assert agent is not None
    assert agent.properties["engine_label"] == "claude-code:opus"
    assert store.get(cap) is not None
    assert store.capability_allows_tool(cap, "read_file")


def test_transaction_is_atomic(tmp_path: Path) -> None:
    path = tmp_path / "entities.sqlite"
    store = EntityStore(path)
    try:
        with store.transaction():
            store.register_agent("coder")
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    reloaded = EntityStore(path)
    assert reloaded.get("agent:coder") is None
