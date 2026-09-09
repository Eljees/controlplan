from __future__ import annotations

from pathlib import Path

from control_kernel.workspace import Workspace


def _workspace(tmp_path: Path) -> Workspace:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    files = ws.entities.register_capability("files", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=files, grantor=owner)
    return ws


def test_deleting_records_does_not_change_who_is_authorized(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    allowed = ws.authorize("agent:coder", "read_file", None, "session:rec")
    denied = ws.authorize("agent:billing", "read_file", None, "session:rec")
    assert allowed.outcome == "allow"
    assert denied.outcome == "deny"
    ws.records.path.unlink()
    again = Workspace(ws.root)
    assert again.authorize("agent:coder", "read_file", None, "session:rec2").outcome == "allow"
    assert again.authorize("agent:billing", "read_file", None, "session:rec2").outcome == "deny"


def test_corrupting_claims_does_not_expand_authority(tmp_path: Path) -> None:
    ws = _workspace(tmp_path)
    ws.claims.upsert(
        statement="coder should have bash",
        asserted_by="agent:coder",
        method="heuristic",
        about=["agent:coder"],
    )
    ws.claims.path.write_bytes(b"{not-json")
    again = Workspace(ws.root)
    assert again.authorize("agent:coder", "read_file", None, "session:cl").outcome == "allow"
    assert again.authorize("agent:coder", "bash", None, "session:cl").outcome == "deny"
    assert again.authorize("agent:billing", "read_file", None, "session:cl").outcome == "deny"
