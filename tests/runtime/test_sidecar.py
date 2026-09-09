from __future__ import annotations

import json
import threading
from pathlib import Path
from urllib.request import urlopen

from adapters.mcp.stdio import handle_jsonrpc
from agentd.server import intercept_remote, serve
from control_kernel.workspace import Workspace


def _listening(ws_root: Path) -> tuple[str, object]:
    ws = Workspace(ws_root)
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    server = serve(ws, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return f"http://{host}:{port}", server


def test_sidecar_lists_and_describes_capabilities(tmp_path: Path) -> None:
    url, server = _listening(tmp_path / "ws")
    try:
        listed = json.loads(urlopen(url + "/v1/capabilities", timeout=2).read().decode("utf-8"))
        described = json.loads(
            urlopen(url + "/v1/capabilities?name=capability:read_file", timeout=2).read().decode("utf-8")
        )
    finally:
        server.shutdown()
        server.server_close()
    assert listed["capabilities"][0]["id"] == "capability:read_file"
    assert listed["capabilities"][0]["tools"] == ["read_file"]
    assert listed["capabilities"][0]["grant_status"] == "active"
    assert described["id"] == "capability:read_file"
    assert described["grants"][0]["principal"] == "agent:coder"


def test_sidecar_denies_ungranted_tool(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    server = serve(ws, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    url = f"http://{host}:{port}"
    try:
        result = intercept_remote(
            url,
            {"adapter": "mcp", "actor": "agent:coder", "tool": "read_file"},
        )
    finally:
        server.shutdown()
        server.server_close()
    assert result["outcome"] == "deny"
    assert result.get("executed") is False


def test_sidecar_allows_granted_tool_and_claude_hook(tmp_path: Path) -> None:
    url, server = _listening(tmp_path / "ws")
    try:
        mcp = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": "agent:coder",
                "tool": "read_file",
                "occurrence": "session:occ-1",
            },
        )
        claude = intercept_remote(
            url,
            {
                "adapter": "claude_code",
                "actor": "agent:coder",
                "tool_name": "read_file",
                "occurrence": "session:occ-2",
            },
        )
    finally:
        server.shutdown()
        server.server_close()
    assert mcp["outcome"] == "allow"
    assert claude["permissionDecision"] == "allow"


def test_unreachable_sidecar_fails_closed() -> None:
    result = intercept_remote(
        "http://127.0.0.1:1",
        {"adapter": "mcp", "actor": "agent:coder", "tool": "read_file"},
        timeout=0.2,
    )
    assert result["allowed"] is False
    assert result["permissionDecision"] == "deny"
    assert "agentd_unreachable" in result["reason"]


def test_mcp_initialize_matches_cursor_schema() -> None:
    reply = handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "cursor", "version": "1"},
            },
        },
        url="http://127.0.0.1:1",
    )
    assert reply is not None
    result = reply["result"]
    assert isinstance(result["capabilities"], dict)
    assert result["serverInfo"]["name"] == "agentd-mcp"
    assert isinstance(result["serverInfo"]["version"], str)
    assert result["protocolVersion"] == "2024-11-05"
    assert "tools" in result["capabilities"]
    assert handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, url="http://127.0.0.1:1") is None
    listed = handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, url="http://127.0.0.1:1")
    assert listed is not None
    assert listed["result"]["tools"] == []


def test_sidecar_enforces_argument_constraints(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("payments", tools=["transfer_funds"])
    ws.entities.grant(
        principal=coder,
        capability_id=cap,
        grantor=owner,
        constraints={"amount": {"maximum": 1000}, "to": {"const": "acc_456"}},
    )
    server = serve(ws, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    url = f"http://{host}:{port}"
    try:
        allowed = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": coder,
                "tool": "transfer_funds",
                "occurrence": "session:pay",
                "arguments": {"amount": 10, "to": "acc_456"},
            },
        )
        denied = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": coder,
                "tool": "transfer_funds",
                "occurrence": "session:pay-over",
                "arguments": {"amount": 9000, "to": "acc_456"},
            },
        )
    finally:
        server.shutdown()
        server.server_close()
    assert allowed["outcome"] == "allow"
    assert denied["outcome"] == "deny"
    assert denied.get("denied_reason") == "constraint_violation"
    assert denied.get("allowed") is False


def test_mcp_jsonrpc_tools_call_is_gated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGENTD_ACTOR", "agent:coder")
    url, server = _listening(tmp_path / "ws")
    try:
        denied = handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "bash", "arguments": {}},
            },
            url=url,
        )
        allowed = handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"occurrence": "session:x"}},
            },
            url=url,
        )
    finally:
        server.shutdown()
        server.server_close()
    assert "error" in denied
    assert "result" in allowed
