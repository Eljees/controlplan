from __future__ import annotations

from pathlib import Path

import pytest

from control_kernel.authorize import authorize
from control_kernel.entities import CorruptStoreError, EntityStore
from control_kernel.ontology import (
    emit_abox,
    emit_document,
    owlrl_close,
    parse_document,
    tbox_ttl,
    validate_compiled,
)


def test_authorize_module_does_not_import_ontology() -> None:
    source = Path(__file__).resolve().parents[2] / "src" / "control_kernel" / "authorize.py"
    text = source.read_text(encoding="utf-8")
    assert "ontology" not in text


def test_valid_store_has_no_shacl_violations(tmp_path: Path) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("read_file", tools=["read_file"])
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    compiled = store.to_compiled()
    assert validate_compiled(compiled) == []
    closed = owlrl_close(compiled)
    assert any(item["o"] == "agent" for item in closed["inferred"] if item["s"] == coder)
    ttl = tbox_ttl() + emit_abox(compiled)
    assert "owl:Class" in ttl
    assert "agent_coder" in ttl or "agent:coder" in ttl or ":agent_coder" in ttl
    round_trip = parse_document(emit_document(compiled))
    assert coder in round_trip["entities"]
    assert any(edge["predicate"] == "grants" for edge in round_trip["edges"])
    assert any(edge["predicate"] == "granted_by" for edge in round_trip["edges"])


def test_authorization_without_grantor_fails_shacl(tmp_path: Path) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    compiled = {
        "entities": {
            "authorization:orphan": {
                "id": "authorization:orphan",
                "kind": "authorization",
                "label": "orphan",
                "properties": {"principal": "agent:coder"},
            }
        },
        "edges": [],
    }
    violations = validate_compiled(compiled)
    shapes = {item["shape"] for item in violations}
    assert "AuthorizationShape" in shapes
    snapshot = tmp_path / "bad.json"
    snapshot.write_text(
        '{"version":"0.1","entities":{"authorization:orphan":{"id":"authorization:orphan","kind":"authorization","label":"x","properties":{"principal":"agent:coder"}}},"edges":[]}',
        encoding="utf-8",
    )
    with pytest.raises(CorruptStoreError, match="ontology"):
        store.restore_from(snapshot)


def test_authorize_still_works_without_calling_ontology(tmp_path: Path) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("read_file", tools=["read_file"])
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    decision = authorize(store, coder, "read_file", None, "session:occ-1")
    assert decision.outcome == "allow"
