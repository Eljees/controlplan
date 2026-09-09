from __future__ import annotations

from pathlib import Path

from agentd import AgentRuntime
from control_kernel.workspace import Workspace


def test_grant_is_dual_written_to_authorizations_table(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    auth = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    ws.authorize(coder, "read_file", None, "session:occ-1")
    rows = ws.records.list_authorizations()
    assert any(row["id"] == auth and row["capability_id"] == cap for row in rows)
    assert "authorizations" in ws.records.table_names()
    assert "lineage_edges" in ws.records.table_names()
    assert "capabilities" in ws.records.table_names()


def test_lineage_is_durable_in_sqlite(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    occ = "session:durable"
    AgentRuntime(ws).intercept(
        coder,
        "read_file",
        None,
        occ,
        task_id="task:password-reset-218",
        file="src/reset.py",
        commit="deadbeef",
        requirement="existing sessions revoked",
        finding="GAP-reset",
    )
    stored = ws.records.lineage_for(occ)
    assert stored["agent"] == coder
    assert stored["task"] == "task:password-reset-218"
    assert stored["tool"] == "read_file"
    assert stored["file"] == "src/reset.py"
    assert stored["commit"] == "deadbeef"
    assert stored["requirement"] == "existing sessions revoked"
    assert stored["finding"] == "GAP-reset"
