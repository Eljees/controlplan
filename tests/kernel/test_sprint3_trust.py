from __future__ import annotations

from pathlib import Path
import time

import pytest

from control_kernel.entities import EntityStore
from control_kernel.trust import TrustIntegrityError, TrustLog
from control_kernel.workspace import Workspace


def test_signed_append_verifies(tmp_path: Path) -> None:
    log = TrustLog(tmp_path / "trust")
    record = log.append("grant", "user:owner", {"principal": "agent:coder"})
    assert record["alg"] == "ed25519"
    assert record["seq"] == 1
    assert record["kid"]
    log.verify()


def test_tampered_signature_fails_closed(tmp_path: Path) -> None:
    log = TrustLog(tmp_path / "trust")
    log.append("grant", "user:owner", {"principal": "agent:coder"})
    raw = log.log_path.read_text(encoding="utf-8")
    log.log_path.write_text(raw.replace("grant", "GRANt", 1), encoding="utf-8")
    with pytest.raises(TrustIntegrityError):
        log.verify()
    with pytest.raises(TrustIntegrityError):
        log.append("revoke", "user:owner", {})


def test_reordered_seq_fails_closed(tmp_path: Path) -> None:
    log = TrustLog(tmp_path / "trust")
    log.append("a", "user:owner", {"n": 1})
    log.append("b", "user:owner", {"n": 2})
    lines = log.log_path.read_text(encoding="utf-8").splitlines()
    log.log_path.write_text(lines[1] + "\n" + lines[0] + "\n", encoding="utf-8")
    with pytest.raises(TrustIntegrityError):
        log.verify()


def test_truncated_log_fails_closed(tmp_path: Path) -> None:
    log = TrustLog(tmp_path / "trust")
    log.append("grant", "user:owner", {"principal": "agent:coder"})
    log.log_path.write_text("{", encoding="utf-8")
    with pytest.raises(TrustIntegrityError):
        log.verify()


def test_foreign_store_id_fails(tmp_path: Path) -> None:
    log = TrustLog(tmp_path / "trust")
    log.append("grant", "user:owner", {})
    line = log.log_path.read_text(encoding="utf-8")
    log.log_path.write_text(
        line.replace(log.store_id, "deadbeef" * 4), encoding="utf-8"
    )
    with pytest.raises(TrustIntegrityError):
        log.verify()


def test_clock_rollback_cannot_resurrect_expired_grant(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(
        principal=coder,
        capability_id=cap,
        grantor=owner,
        valid_until="2026-01-01T00:00:00+00:00",
    )
    later = ws.clock.now("2026-08-28T12:00:00+00:00")
    assert later == "2026-08-28T12:00:00+00:00"
    rolled = ws.clock.now("2020-01-01T00:00:00+00:00")
    assert rolled == "2026-08-28T12:00:00+00:00"
    decision = ws.authorize(coder, "read_file", None, "session:occ-1")
    assert decision.allowed is False


def test_workspace_refuses_authorize_on_corrupt_log(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    ws.trust.log_path.write_text("{broken", encoding="utf-8")
    with pytest.raises(TrustIntegrityError):
        ws.authorize(coder, "read_file", None, "session:occ-1")


def test_restore_requires_verified_log(tmp_path: Path) -> None:
    log = TrustLog(tmp_path / "trust")
    log.append("seed", "user:owner", {"ok": True})
    records = log.restore_verified()
    assert records[0]["op"] == "seed"
    log.log_path.write_text(log.log_path.read_text(encoding="utf-8") + "x", encoding="utf-8")
    with pytest.raises(TrustIntegrityError):
        log.restore_verified()


def test_keys_live_outside_entity_store(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    pem = tmp_path / "ws" / "trust" / "keys" / "ed25519.pem"
    store = tmp_path / "ws" / "entities.sqlite"
    assert pem.exists()
    assert "BEGIN" in pem.read_text(encoding="utf-8")
    assert "ENCRYPTED" in pem.read_text(encoding="utf-8")
    assert (tmp_path / "ws" / "trust" / "keys" / "wrap").exists()
    if store.exists():
        assert b"BEGIN" not in store.read_bytes()
        EntityStore(store)


def test_wrapped_key_roundtrip_is_fast(tmp_path: Path) -> None:
    t0 = time.perf_counter()
    log = TrustLog(tmp_path / "trust")
    log.append("grant", "user:owner", {"n": 1})
    assert time.perf_counter() - t0 < 2.5
    pem = (tmp_path / "trust" / "keys" / "ed25519.pem").read_text(encoding="utf-8")
    assert "BEGIN ENCRYPTED PRIVATE KEY" in pem
    t1 = time.perf_counter()
    again = TrustLog(tmp_path / "trust")
    again.verify()
    assert again.seq() == 1
    assert time.perf_counter() - t1 < 2.5
