"""Classify tools for operator UX. Does not change ``authorize()``.

Bare shell names (``bash``, ``shell``, Cursor ``run_terminal_cmd``, …) are
``risk:critical``. Program-scoped names (``bash:git``) are the preferred grant.
"""

from __future__ import annotations

from typing import Any, Iterable

UNRESTRICTED_SHELL_TOOLS = frozenset(
    {
        "bash",
        "shell",
        "sh",
        "zsh",
        "terminal",
        "run_command",
        "run_shell_command",
        "run_terminal_cmd",
        "execute_command",
        "exec",
    }
)

PREFERRED_SCOPED_SHELL = "bash:<program>"


def normalize_tool_name(tool: str) -> str:
    name = (tool or "").strip()
    if name.lower().startswith("hermes:"):
        name = name.split(":", 1)[1]
    return name.lower()


def is_unrestricted_shell(tool: str) -> bool:
    name = normalize_tool_name(tool)
    if ":" in name:
        prefix, rest = name.split(":", 1)
        if rest:
            return False
        return prefix in UNRESTRICTED_SHELL_TOOLS
    return name in UNRESTRICTED_SHELL_TOOLS


def unrestricted_shell_tools(tools: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    for tool in tools:
        if is_unrestricted_shell(tool):
            name = normalize_tool_name(tool).rstrip(":")
            seen.add(name)
    return sorted(seen)


def tools_risk(tools: Iterable[str]) -> str:
    return "critical" if unrestricted_shell_tools(tools) else "standard"


def risk_report(tools: Iterable[str]) -> dict[str, Any]:
    unrestricted = unrestricted_shell_tools(tools)
    critical = bool(unrestricted)
    return {
        "risk": "critical" if critical else "standard",
        "unrestricted_shell": unrestricted,
        "prefer": PREFERRED_SCOPED_SHELL if critical else None,
    }
