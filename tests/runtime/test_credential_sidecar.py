from __future__ import annotations

import threading
from pathlib import Path

from agentd.server import intercept_remote, serve
from control_kernel.credential import issue
from control_kernel.workspace import Workspace


def _granted(tmp_path: Path) -> Workspace:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    ws.entities.register_agent("billing", serves=owner)
    cap = ws.entities.register_capability("files", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    return ws


def _serve(ws: Workspace, **kwargs) -> tuple[str, object]:
    server = serve(ws, host="127.0.0.1", port=0, **kwargs)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    return f"http://{host}:{port}", server


def test_level1_caller_actor_still_works_without_credential(tmp_path: Path) -> None:
    ws = _granted(tmp_path)
    url, server = _serve(ws)
    try:
        result = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:coder",
                "tool": "read_file",
                "occurrence": "session:l1",
            },
        )
    finally:
        server.shutdown()
        server.server_close()
    assert result["outcome"] == "allow"
    assert result["stages"]["ground"]["identity_assurance"] == 1
    assert result["stages"]["ground"]["source"] == "caller"


def test_credential_binds_actor_and_rejects_confused_deputy(tmp_path: Path) -> None:
    ws = _granted(tmp_path)
    token = issue(ws.trust, ws.entities, agent_id="agent:coder", replay=ws.replay)
    url, server = _serve(ws)
    try:
        allowed = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:coder",
                "tool": "read_file",
                "occurrence": "session:l2",
                "actor_token": token,
            },
        )
        spoof = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:billing",
                "tool": "read_file",
                "occurrence": "session:spoof",
                "actor_token": token,
            },
        )
    finally:
        server.shutdown()
        server.server_close()
    assert allowed["outcome"] == "allow"
    assert allowed["stages"]["ground"]["identity_assurance"] == 2
    assert allowed["stages"]["ground"]["source"] == "credential"
    assert spoof["outcome"] == "deny"
    assert spoof.get("denied_reason") == "confused_deputy"


def test_token_subset_cannot_widen_and_graph_still_decides(tmp_path: Path) -> None:
    ws = _granted(tmp_path)
    token = issue(
        ws.trust,
        ws.entities,
        agent_id="agent:coder",
        capabilities=["capability:files"],
        replay=ws.replay,
    )
    url, server = _serve(ws)
    try:
        denied_tool = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:coder",
                "tool": "bash",
                "occurrence": "session:wide",
                "actor_token": token,
            },
        )
        billing = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:billing",
                "tool": "read_file",
                "occurrence": "session:billing",
            },
        )
    finally:
        server.shutdown()
        server.server_close()
    assert denied_tool["outcome"] == "deny"
    assert denied_tool.get("denied_reason") == "token_capability_denied"
    assert billing["outcome"] == "deny"
    assert billing.get("denied_reason") == "no_authorization"


def test_require_credential_denies_missing_token(tmp_path: Path) -> None:
    ws = _granted(tmp_path)
    url, server = _serve(ws, require_credential=True)
    try:
        result = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:coder",
                "tool": "read_file",
                "occurrence": "session:hard",
            },
        )
    finally:
        server.shutdown()
        server.server_close()
    assert result["outcome"] == "deny"
    assert result.get("denied_reason") == "missing_credential"


def test_occurrence_bound_credential_rejects_other_session(tmp_path: Path) -> None:
    ws = _granted(tmp_path)
    token = issue(
        ws.trust,
        ws.entities,
        agent_id="agent:coder",
        occurrence_id="session:9281",
        replay=ws.replay,
    )
    url, server = _serve(ws)
    try:
        ok = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:coder",
                "tool": "read_file",
                "occurrence": "session:9281",
                "actor_token": token,
            },
        )
        other = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:coder",
                "tool": "read_file",
                "occurrence": "session:other",
                "actor_token": token,
            },
        )
    finally:
        server.shutdown()
        server.server_close()
    assert ok["outcome"] == "allow"
    assert other["outcome"] == "deny"
    assert other.get("denied_reason") == "occurrence_mismatch"


def test_remint_denies_stolen_token_on_intercept(tmp_path: Path) -> None:
    ws = _granted(tmp_path)
    stolen = issue(ws.trust, ws.entities, agent_id="agent:coder", replay=ws.replay)
    live = issue(ws.trust, ws.entities, agent_id="agent:coder", replay=ws.replay)
    url, server = _serve(ws)
    try:
        rejected = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:coder",
                "tool": "read_file",
                "occurrence": "session:stolen",
                "actor_token": stolen,
            },
        )
        allowed = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:coder",
                "tool": "read_file",
                "occurrence": "session:live",
                "actor_token": live,
            },
        )
    finally:
        server.shutdown()
        server.server_close()
    assert rejected["outcome"] == "deny"
    assert rejected.get("denied_reason") == "credential_replay"
    assert allowed["outcome"] == "allow"
