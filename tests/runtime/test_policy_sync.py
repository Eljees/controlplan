from __future__ import annotations

import json
import threading
from pathlib import Path
from urllib.request import Request, urlopen

from agentctl.cli import main
from agentd.server import intercept_remote, serve
from control_kernel.workspace import Workspace


def _seed(root: Path) -> Workspace:
    ws = Workspace(root)
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("files", tools=["read_file"])
    return ws


def test_second_workspace_sees_grant_via_policy_state(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    ws = _seed(root)
    coder = "agent:coder"
    cap = "capability:files"
    before = ws.sync_policy()
    assert before["status"] == "CURRENT"
    version = before["desired_policy_version"]
    other = Workspace(root)
    other.entities.grant(principal=coder, capability_id=cap, grantor="user:owner")
    after = other.sync_policy()
    assert after["desired_policy_version"] > version
    ws.entities.reload()
    decision = ws.authorize(coder, "read_file", None, "session:sync")
    assert decision.outcome == "allow"
    assert ws.sync_policy()["status"] == "CURRENT"


def test_sidecar_picks_up_cli_grant_without_restart(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    ws = _seed(root)
    server = serve(ws, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    url = f"http://{host}:{port}"
    try:
        denied = intercept_remote(
            url,
            {"adapter": "mcp", "actor": "agent:coder", "tool": "read_file", "occurrence": "session:a"},
        )
        cli = Workspace(root)
        cli.entities.grant(
            principal="agent:coder",
            capability_id="capability:files",
            grantor="user:owner",
        )
        allowed = intercept_remote(
            url,
            {"adapter": "mcp", "actor": "agent:coder", "tool": "read_file", "occurrence": "session:b"},
        )
        health = json.loads(urlopen(url + "/health", timeout=2).read().decode("utf-8"))
        synced = json.loads(
            urlopen(
                Request(
                    url + "/v1/sync",
                    data=b"{}",
                    method="POST",
                    headers={"Content-Type": "application/json"},
                ),
                timeout=2,
            ).read().decode("utf-8")
        )
    finally:
        server.shutdown()
        server.server_close()
    assert denied["outcome"] == "deny"
    assert allowed["outcome"] == "allow"
    assert health["status"] == "CURRENT"
    assert health["desired_policy_version"] == health["runtime_policy_version"]
    assert synced["status"] == "CURRENT"


def test_stale_policy_denies_and_status_shows_stale(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    ws = _seed(root)
    ws.entities.grant(principal="agent:coder", capability_id="capability:files", grantor="user:owner")
    path = ws.entities.policy_state_path
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["digest"] = "0" * 64
    path.write_text(json.dumps(raw), encoding="utf-8")
    server = serve(ws, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    url = f"http://{host}:{port}"
    try:
        result = intercept_remote(
            url,
            {"adapter": "mcp", "actor": "agent:coder", "tool": "read_file", "occurrence": "session:stale"},
        )
        health = json.loads(urlopen(url + "/health", timeout=2).read().decode("utf-8"))
    finally:
        server.shutdown()
        server.server_close()
    assert result["outcome"] == "deny"
    assert result.get("denied_reason") == "stale_policy"
    assert health["status"] == "STALE"
    assert health["ok"] is True


def test_invalid_policy_state_is_stale_not_silent_allow(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    ws = _seed(root)
    ws.entities.grant(principal="agent:coder", capability_id="capability:files", grantor="user:owner")
    ws.entities.policy_state_path.write_text("{half-of-v41\n", encoding="utf-8")
    other = Workspace(root)
    status = other.sync_policy()
    assert status["status"] == "STALE"
    denied = other.authorize("agent:coder", "read_file", None, "session:invalid")
    assert denied.outcome == "deny"
    assert denied.denied_reason == "stale_policy"


def test_status_and_sync_cli(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    _seed(root)
    assert main(["--root", str(root), "status"]) == 0
    assert main(["--root", str(root), "sync", "--agentd-url", "http://127.0.0.1:1"]) == 1
