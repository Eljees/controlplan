from __future__ import annotations

import json
import os
import sys

# Stdlib-only import path: agentd.client must never pull the kernel in.
from agentd.client import DEFAULT_URL, intercept_remote

_PROTOCOL = "2024-11-05"
_SERVER_INFO = {"name": "agentd-mcp", "version": "0.1.0"}


def handle_jsonrpc(message: dict, *, url: str) -> dict | None:
    method = message.get("method")
    req_id = message.get("id")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": _PROTOCOL,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": dict(_SERVER_INFO),
            },
        }
    if method == "notifications/initialized" or method == "initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": []}}
    if method == "tools/call":
        params = message.get("params") or {}
        arguments = params.get("arguments") or {}
        path = arguments.get("file_path") or arguments.get("path")
        payload = {
            "adapter": "mcp",
            "actor": os.environ.get("AGENTD_ACTOR", "agent:mcp"),
            "tool": params.get("name") or params.get("tool"),
            "target": path or arguments.get("url"),
            "occurrence": arguments.get("occurrence"),
            "cwd": os.getcwd(),
            "arguments": arguments,
            "tool_input": arguments,
        }
        if isinstance(path, str) and path.strip() and not path.strip().startswith(("http://", "https://")):
            payload["file"] = path.strip()
        result = intercept_remote(url, payload)
        if result.get("outcome") != "allow" and result.get("allowed") is not True:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32000,
                    "message": result.get("reason") or result.get("outcome") or "denied",
                    "data": result,
                },
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"unknown method {method}"},
    }


def main() -> int:
    url = os.environ.get("AGENTD_URL", DEFAULT_URL)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        message = json.loads(line)
        reply = handle_jsonrpc(message, url=url)
        if reply is None:
            continue
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
