from __future__ import annotations

import json
import os
import sys

# Stdlib-only import path: agentd.client must never pull the kernel in.
from agentd.client import DEFAULT_URL, intercept_remote

# Cursor built-in names → kernel tool names used by grants / demo.
_CURSOR_TOOL_ALIASES = {
    "read": "read_file",
    "readfile": "read_file",
    "write": "write_file",
    "writefile": "write_file",
    "stredit": "write_file",
    "strreplace": "write_file",
    "applypatch": "write_file",
    "editnotebook": "write_file",
    "deletetool": "write_file",
    "delete": "write_file",
    "shell": "bash",
    "bash": "bash",
    "grep": "read_file",
    "glob": "read_file",
    "semanticsearch": "read_file",
    "readdir": "read_file",
    "websearch": "web_search",
    "web_search": "web_search",
    "webfetch": "web_fetch",
    "web_fetch": "web_fetch",
    "task": "task",
}


def map_cursor_tool(name: str) -> str:
    raw = str(name or "").strip()
    if raw.lower().startswith("mcp:"):
        raw = raw.split(":", 1)[-1]
    leaf = raw.split(":")[-1].strip()
    key = "".join(ch for ch in leaf.lower() if ch.isalnum() or ch == "_")
    return _CURSOR_TOOL_ALIASES.get(key, leaf.lower() or "unknown")


def cursor_intercept_fields(hook: dict) -> dict:
    """Turn a Cursor hook stdin payload into intercept fields."""
    tool_input = hook.get("tool_input") or hook.get("arguments") or hook.get("params") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    command = hook.get("command") or tool_input.get("command")
    if isinstance(command, str):
        command = command.strip() or None
    else:
        command = None
    raw_tool = (
        hook.get("tool_name")
        or hook.get("toolName")
        or hook.get("tool")
        or ("Shell" if command else "")
    )
    path = (
        tool_input.get("file_path")
        or tool_input.get("path")
        or hook.get("file_path")
        or hook.get("path")
        or hook.get("target")
    )
    actor = hook.get("actor") or os.environ.get("AGENTD_ACTOR", "agent:cursor")
    occurrence = hook.get("occurrence")
    if not occurrence and hook.get("conversation_id"):
        occurrence = f"session:{hook['conversation_id']}"
    if not occurrence and hook.get("session_id"):
        occurrence = f"session:{hook['session_id']}"
    return {
        "actor": str(actor),
        "tool": map_cursor_tool(str(raw_tool)),
        "target": str(path) if path else None,
        "file": str(path) if path else None,
        "command": command,
        "cwd": hook.get("cwd") or os.getcwd(),
        "occurrence": occurrence,
        "task_id": hook.get("task_id"),
        "commit": hook.get("commit"),
        "arguments": dict(tool_input),
    }


def decision_to_cursor(result: dict) -> dict:
    """Cursor command hooks accept permission allow|deny|ask."""
    perm = result.get("permission") or result.get("permissionDecision")
    outcome = result.get("outcome")
    if perm == "allow" or outcome == "allow" or result.get("allowed") is True:
        permission = "allow"
    elif perm in {"ask", "confirm"} or outcome == "confirm":
        permission = "ask"
    else:
        permission = "deny"
    reason = result.get("reason") or result.get("denied_reason") or outcome or permission
    body = {
        "permission": permission,
        "occurrence": result.get("occurrence"),
        "stages": result.get("stages"),
    }
    if permission != "allow":
        message = f"agentd {permission}: {reason}"
        body["user_message"] = message
        body["agent_message"] = message
        body["reason"] = reason
    return body


def main() -> int:
    """Cursor preToolUse / beforeShellExecution / beforeMCPExecution stdin hook."""
    hook = json.load(sys.stdin)
    hook["adapter"] = "cursor"
    hook.setdefault("actor", os.environ.get("AGENTD_ACTOR", "agent:cursor"))
    hook.setdefault("cwd", os.getcwd())
    url = os.environ.get("AGENTD_URL", DEFAULT_URL)
    result = intercept_remote(url, hook)
    body = decision_to_cursor(result)
    sys.stdout.write(json.dumps(body) + "\n")
    if body.get("permission") == "allow":
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
