"""agentd: local intercept sidecar.

The package namespace is lazy (PEP 562) so that ``import agentd.client`` from a
hook adapter does not load the runtime, pydantic, or cryptography. Accessing any
runtime symbol on the package (``agentd.serve``, ``agentd.AgentRuntime``) still
works and resolves on first use.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any

from agentd.client import (
    DEFAULT_BIND,
    DEFAULT_PORT,
    DEFAULT_URL,
    health_remote,
    intercept_remote,
    report_events_remote,
)

_RUNTIME = {
    "AgentRuntime": "agentd.runtime",
    "handle_claude_code_pre_tool_use": "agentd.runtime",
    "handle_cursor_hook": "agentd.runtime",
    "handle_mcp_tool_call": "agentd.runtime",
    "serve": "agentd.server",
}

__all__ = [
    "AgentRuntime",
    "DEFAULT_BIND",
    "DEFAULT_PORT",
    "DEFAULT_URL",
    "handle_claude_code_pre_tool_use",
    "handle_cursor_hook",
    "handle_mcp_tool_call",
    "health_remote",
    "intercept_remote",
    "report_events_remote",
    "serve",
]


def __getattr__(name: str) -> Any:
    module_name = _RUNTIME.get(name)
    if module_name is None:
        raise AttributeError(f"module 'agentd' has no attribute {name!r}")
    return getattr(import_module(module_name), name)
