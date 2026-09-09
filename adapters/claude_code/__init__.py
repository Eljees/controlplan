"""Claude Code adapter. Lazy: ``python -m adapters.claude_code.pre_tool_use`` must not load the kernel."""

from __future__ import annotations

from importlib import import_module
from typing import Any

__all__ = ["handle_claude_code_pre_tool_use"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        return getattr(import_module("agentd.runtime"), name)
    raise AttributeError(f"module 'adapters.claude_code' has no attribute {name!r}")
