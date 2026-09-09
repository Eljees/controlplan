"""MCP adapter. Lazy: ``python -m adapters.mcp.stdio`` must not load the kernel."""

from __future__ import annotations

from importlib import import_module
from typing import Any

__all__ = ["handle_mcp_tool_call"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        return getattr(import_module("agentd.runtime"), name)
    raise AttributeError(f"module 'adapters.mcp' has no attribute {name!r}")
