from __future__ import annotations

import json
import os
import sys

# Stdlib-only import path: agentd.client must never pull the kernel in.
from agentd.client import DEFAULT_URL, report_events_remote

_WRITE_TOOLS = frozenset(
    {"write", "write_file", "edit", "strreplace", "notebookedit", "applypatch"}
)


def events_from_claude_post(hook: dict) -> list[dict]:
    """Normalize a Claude Code PostToolUse payload into session events."""
    tool_input = hook.get("tool_input") or hook.get("arguments") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    path = tool_input.get("file_path") or tool_input.get("path") or hook.get("file_path")
    command = tool_input.get("command") or hook.get("command")
    tool = str(hook.get("tool_name") or hook.get("tool") or "unknown")
    occurrence = hook.get("occurrence")
    if not occurrence and hook.get("session_id"):
        occurrence = f"session:{hook['session_id']}"
    actor = hook.get("actor") or os.environ.get("AGENTD_ACTOR", "agent:claude-code")
    response = hook.get("tool_response") or hook.get("result") or {}
    if not isinstance(response, dict):
        response = {}
    exit_code = response.get("exit_code")
    if exit_code is None:
        exit_code = response.get("exitCode")
    if exit_code is None and response.get("interrupted"):
        exit_code = 1
    target = path or command
    events = [
        {
            "type": "tool.completed",
            "tool": tool,
            "target": target,
            "occurrence": occurrence,
            "actor": actor,
            "exit_code": exit_code,
            "duration_ms": response.get("duration_ms") or response.get("durationMs"),
        }
    ]
    leaf = "".join(ch for ch in tool.lower() if ch.isalnum() or ch == "_")
    if path and leaf in _WRITE_TOOLS:
        events.append(
            {
                "type": "artifact.changed",
                "tool": tool,
                "path": path,
                "target": path,
                "occurrence": occurrence,
                "actor": actor,
            }
        )
    if command and "pytest" in str(command):
        events.append(
            {
                "type": "test.completed",
                "tool": tool,
                "target": command,
                "occurrence": occurrence,
                "actor": actor,
                "exit_code": exit_code,
                "name": command,
            }
        )
    return events


def main() -> int:
    """Claude Code PostToolUse stdin hook. Best-effort; never fails the tool."""
    try:
        hook = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0
    if not isinstance(hook, dict):
        return 0
    hook.setdefault("actor", os.environ.get("AGENTD_ACTOR", "agent:claude-code"))
    events = events_from_claude_post(hook)
    if not events:
        return 0
    url = os.environ.get("AGENTD_URL", DEFAULT_URL)
    report_events_remote(url, {"actor": hook.get("actor"), "events": events})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
