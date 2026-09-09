from __future__ import annotations

from pathlib import Path

import pytest

from agentd import AgentRuntime, handle_mcp_tool_call
from control_kernel.authorize import authorize
from control_kernel.entities import CorruptStoreError, EntityStore
from control_kernel.trust import TrustIntegrityError, TrustLog
from control_kernel.workspace import Workspace


def test_empty_tools_is_not_unconstrained(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("all", tools=[])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    assert ws.authorize(coder, "bash", None, "session:occ-1").allowed is False


def test_parent_does_not_automatically_grant_child(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    parent = ws.entities.register_agent("parent", serves=owner)
    child = ws.entities.register_agent("child", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(principal=parent, capability_id=cap, grantor=owner)
    ws.entities.relate(child, "child_of", parent)
    assert ws.authorize(child, "read_file", None, "session:occ-1").allowed is False


def test_fake_delegation_without_occurrence_denied(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    helper = ws.entities.register_agent("helper", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    ws.entities.relate(helper, "delegated_by", coder)
    assert ws.authorize(helper, "read_file", None, "session:occ-1").allowed is False


def test_mcp_deny_does_not_execute(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    runtime = AgentRuntime(ws)
    ran = {"n": 0}

    def execute() -> str:
        ran["n"] += 1
        return "nope"

    mcp = handle_mcp_tool_call(
        runtime,
        {"actor": coder, "tool": "bash", "occurrence": "session:a", "execute": execute},
    )
    assert mcp["executed"] is False
    assert ran["n"] == 0


@pytest.mark.parametrize(
    "fault",
    (
        "tamper",
        "truncate",
        "reorder",
        "foreign_store",
        "bad_restore_bytes",
        "corrupt_entities",
        "clock_rollback",
        "stale_cache_after_revoke",
        "expired_grant",
        "missing_scope",
        "invalid_sig_field",
        "empty_log_line_then_garbage",
    ),
)
def test_fault_injection_fails_closed(tmp_path: Path, fault: str) -> None:
    if fault == "corrupt_entities":
        path = tmp_path / "entities.sqlite"
        store = EntityStore(path)
        store.register_agent("coder")
        store.close()
        path.write_bytes(b"not-a-database")
        with pytest.raises(CorruptStoreError):
            EntityStore(path)
        return

    if fault in {"tamper", "truncate", "reorder", "foreign_store", "bad_restore_bytes", "invalid_sig_field", "empty_log_line_then_garbage"}:
        log = TrustLog(tmp_path / "trust")
        log.append("grant", "user:owner", {"n": 1})
        log.append("grant", "user:owner", {"n": 2})
        raw = log.log_path.read_text(encoding="utf-8")
        if fault == "tamper":
            log.log_path.write_text(raw.replace("grant", "GRANt", 1), encoding="utf-8")
        elif fault == "truncate":
            log.log_path.write_text("{", encoding="utf-8")
        elif fault == "reorder":
            lines = [line for line in raw.splitlines() if line.strip()]
            log.log_path.write_text(lines[1] + "\n" + lines[0] + "\n", encoding="utf-8")
        elif fault == "foreign_store":
            log.log_path.write_text(raw.replace(log.store_id, "ff" * 16), encoding="utf-8")
        elif fault == "bad_restore_bytes":
            log.log_path.write_text(raw + "x", encoding="utf-8")
        elif fault == "invalid_sig_field":
            log.log_path.write_text(raw.replace('"sig": "', '"sig": "00'), encoding="utf-8")
        else:
            log.log_path.write_text(raw + "\nnot-json\n", encoding="utf-8")
        with pytest.raises(TrustIntegrityError):
            log.verify()
        return

    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    if fault == "expired_grant":
        ws.entities.grant(
            principal=coder,
            capability_id=cap,
            grantor=owner,
            valid_until="2020-01-01T00:00:00+00:00",
        )
        assert ws.authorize(coder, "read_file", None, "session:occ-1").allowed is False
        return
    if fault == "missing_scope":
        ws.entities.grant(
            principal=coder,
            capability_id=cap,
            grantor=owner,
            scoped_to="artifact:repo-a",
        )
        assert ws.authorize(coder, "read_file", None, "session:occ-1").allowed is False
        return
    auth_id = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    if fault == "stale_cache_after_revoke":
        assert ws.authorize(coder, "read_file", None, "session:occ-1").allowed is True
        ws.entities.revoke(auth_id, revoked_by=owner)
        assert ws.authorize(coder, "read_file", None, "session:occ-1").allowed is False
        return
    if fault == "clock_rollback":
        ws.clock.now("2026-08-28T12:00:00+00:00")
        assert ws.clock.now("2020-01-01T00:00:00+00:00") == "2026-08-28T12:00:00+00:00"
        return
    raise AssertionError(fault)


@pytest.mark.parametrize("ghost", range(40))
def test_unknown_actor_cannot_use_live_grant(tmp_path: Path, ghost: int) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("read_file", tools=["read_file"])
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    decision = authorize(store, f"agent:ghost-{ghost}", "read_file", None, "session:occ-1")
    assert decision.allowed is False
    assert decision.outcome == "deny"
