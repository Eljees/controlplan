"""Cursor adapter. Lazy: ``python -m adapters.cursor.hook`` must not load the kernel."""

from __future__ import annotations

from importlib import import_module
from typing import Any

__all__ = ["handle_cursor_hook"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        return getattr(import_module("agentd.runtime"), name)
    raise AttributeError(f"module 'adapters.cursor' has no attribute {name!r}")
