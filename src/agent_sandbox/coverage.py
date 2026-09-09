"""Honest sandbox coverage. A shell jail is not an agent jail."""

from __future__ import annotations

ADAPTER_COVERAGE = {
    "claude": "FULL PROCESS",
    "codex": "FULL PROCESS",
    "cursor": "TOOL-LEVEL / WORKSPACE-LEVEL",
    "copilot": "TOOL-LEVEL / WORKSPACE-LEVEL",
    "cline": "TOOL-LEVEL / WORKSPACE-LEVEL",
    "roo": "TOOL-LEVEL / WORKSPACE-LEVEL",
    "mcp": "TOOL-LEVEL / WORKSPACE-LEVEL",
}

NOTES = {
    "claude": "Launch the Claude Code CLI inside the sandbox. Every FS/net/process effect originates inside the boundary.",
    "codex": "Launch the Codex CLI inside the sandbox (generic MCP still talks to agentd).",
    "cursor": "Cursor's editor Write can still touch the host checkout unless the IDE uses the sandboxed worktree. Sandboxing bash does not constrain the GUI process.",
    "copilot": "Experimental adapter. Native editor tools are not process-contained.",
    "cline": "Experimental adapter. Native editor tools are not process-contained.",
    "roo": "Experimental adapter. Native editor tools are not process-contained.",
    "mcp": "MCP stdio can be launched inside the sandbox; the host editor is not.",
}


def render_coverage() -> str:
    lines = ["SANDBOX COVERAGE", "Adapter\tContainment"]
    for name in ("claude", "codex", "cursor", "mcp", "copilot", "cline", "roo"):
        lines.append(f"{name}\t{ADAPTER_COVERAGE[name]}")
        lines.append(f"  {NOTES[name]}")
    lines.append("")
    lines.append("FULL PROCESS means the agent runtime is launched inside the sandbox.")
    lines.append("TOOL-LEVEL / WORKSPACE-LEVEL means only intercepted tools/worktree are contained.")
    return "\n".join(lines)
