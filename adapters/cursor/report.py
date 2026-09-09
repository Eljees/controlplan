from __future__ import annotations

import json
import os
import sys

# Stdlib-only import path: agentd.client must never pull the kernel in.
from agentd.client import DEFAULT_URL, hunk_remote, report_events_remote
from adapters.cursor.hook import map_cursor_tool

_WRITE_TOOLS = frozenset({"write_file"})


def events_from_cursor_after(hook: dict) -> list[dict]:
    """Normalize Cursor afterFileEdit / afterShellExecution into session events."""
    tool_input = hook.get("tool_input") or hook.get("arguments") or hook.get("params") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    command = hook.get("command") or tool_input.get("command")
    path = (
        hook.get("file_path")
        or hook.get("path")
        or tool_input.get("file_path")
        or tool_input.get("path")
    )
    raw_tool = hook.get("tool_name") or hook.get("toolName") or hook.get("tool") or ""
    if not raw_tool:
        raw_tool = "Shell" if command else ("Write" if path else "unknown")
    tool = map_cursor_tool(str(raw_tool))
    actor = hook.get("actor") or os.environ.get("AGENTD_ACTOR", "agent:cursor")
    occurrence = hook.get("occurrence")
    if not occurrence and hook.get("conversation_id"):
        occurrence = f"session:{hook['conversation_id']}"
    if not occurrence and hook.get("session_id"):
        occurrence = f"session:{hook['session_id']}"
    exit_code = hook.get("exitCode")
    if exit_code is None:
        exit_code = hook.get("exit_code")
    if exit_code is None:
        exit_code = tool_input.get("exitCode")
    duration = hook.get("duration") or hook.get("duration_ms") or hook.get("durationMs")
    events = [
        {
            "type": "tool.completed",
            "tool": tool,
            "target": path or command,
            "occurrence": occurrence,
            "actor": actor,
            "exit_code": exit_code,
            "duration_ms": duration,
        }
    ]
    if path and (tool in _WRITE_TOOLS or hook.get("file_path") or hook.get("edits")):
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
    """Cursor after-event stdin hook. Best-effort; never fails the tool."""
    try:
        hook = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0
    if not isinstance(hook, dict):
        return 0
    hook.setdefault("actor", os.environ.get("AGENTD_ACTOR", "agent:cursor"))
    events = events_from_cursor_after(hook)
    if not events:
        return 0
    url = os.environ.get("AGENTD_URL", DEFAULT_URL)
    report_events_remote(url, {"actor": hook.get("actor"), "events": events})
    path = None
    for event in events:
        if event.get("type") == "artifact.changed" and event.get("path"):
            path = event.get("path")
            break
    if path:
        try:
            note = hunk_remote(url, str(path), occurrence=events[0].get("occurrence"))
        except Exception:
            return 0
        if note.get("ok") or note.get("action"):
            message = note.get("message") or _hunk_fallback(note)
            body = {
                "user_message": message,
                "agent_message": message,
                "hunk": {
                    "path": note.get("path") or path,
                    "relation": note.get("relation"),
                    "action": note.get("action"),
                    "requirements": note.get("requirements") or [],
                    "risk": note.get("risk"),
                },
            }
            sys.stdout.write(json.dumps(body) + "\n")
    return 0


def _hunk_fallback(note: dict) -> str:
    action = note.get("action") or "confirm"
    path = note.get("path") or ""
    return f"hunk {path}\nrecommended: {action} (Cursor Apply)"


if __name__ == "__main__":
    raise SystemExit(main())
