"""In-process tool gate for Python agent frameworks.

LangChain, LangGraph, OpenAI Agents, CrewAI, Aider, AutoGen/AG2, and PydanticAI
all end in "call this callable." This module asks ``agentd`` first and fails
closed. It does not import those frameworks; wrappers duck-type whatever object
you pass.
"""

from __future__ import annotations

import functools
import inspect
import os
from typing import Any, Callable

from agentd.client import DEFAULT_URL, intercept_remote


class ToolDenied(PermissionError):
    """Raised when agentd denies or cannot reach a decision. The tool must not run."""

    def __init__(self, result: dict[str, Any]) -> None:
        self.result = result
        reason = result.get("reason") or result.get("denied_reason") or result.get("outcome") or "denied"
        super().__init__(str(reason))


def authorize_tool(
    tool: str,
    *,
    actor: str | None = None,
    target: str | None = None,
    command: str | None = None,
    url: str | None = None,
    adapter: str = "python",
    extra: dict[str, Any] | None = None,
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "adapter": adapter,
        "actor": actor or os.environ.get("AGENTD_ACTOR", "agent:python"),
        "tool": tool,
        "target": target,
        "cwd": os.getcwd(),
    }
    if arguments:
        payload["arguments"] = arguments
        payload["tool_input"] = arguments
    elif command:
        payload["tool_input"] = {"command": command}
    if extra:
        payload.update(extra)
    if not payload.get("file"):
        path = _file_from_target(payload.get("target")) or _file_from_args(arguments)
        if path:
            payload["file"] = path
    result = intercept_remote(url or os.environ.get("AGENTD_URL", DEFAULT_URL), payload)
    allowed = (
        result.get("outcome") == "allow"
        or result.get("allowed") is True
        or result.get("permissionDecision") == "allow"
        or result.get("permission") == "allow"
    )
    if not allowed:
        raise ToolDenied(result)
    return result


def _tool_name(obj: Any, fallback: str = "tool") -> str:
    for attr in ("name", "tool_name", "__name__"):
        value = getattr(obj, attr, None)
        if isinstance(value, str) and value:
            return value
    return fallback


def _file_from_target(target: Any) -> str | None:
    if not isinstance(target, str) or not target.strip():
        return None
    text = target.strip()
    if text.startswith(("http://", "https://")):
        return None
    lowered = text.lower()
    if "/" in text or text.startswith("."):
        return text
    if any(
        lowered.endswith(ext)
        for ext in (".py", ".ts", ".tsx", ".js", ".jsx", ".md", ".json", ".yml", ".yaml", ".toml", ".txt", ".env")
    ):
        return text
    return None


def _file_from_args(arguments: dict[str, Any] | None) -> str | None:
    if not arguments:
        return None
    for key in ("file_path", "path", "file"):
        found = _file_from_target(arguments.get(key))
        if found:
            return found
    return None


def _target_from_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str | None:
    for key in ("file_path", "path", "target"):
        value = kwargs.get(key)
        if isinstance(value, str) and value:
            return value
    if kwargs:
        first = next(iter(kwargs.values()))
        if isinstance(first, str) and ("/" in first or first.endswith((".py", ".ts", ".js", ".md"))):
            return first
    if args:
        if isinstance(args[0], str):
            return args[0]
        if isinstance(args[0], dict):
            for key in ("file_path", "path", "target"):
                value = args[0].get(key)
                if isinstance(value, str) and value:
                    return value
    return None


def _arguments_from_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any] | None:
    if kwargs:
        return dict(kwargs)
    if args and isinstance(args[0], dict):
        return dict(args[0])
    return None


def _command_from_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str | None:
    for key in ("command", "cmd"):
        value = kwargs.get(key)
        if isinstance(value, str) and value:
            return value
    if args and isinstance(args[0], dict) and isinstance(args[0].get("command"), str):
        return args[0]["command"]
    return None


def gate_callable(
    fn: Callable[..., Any],
    *,
    name: str | None = None,
    actor: str | None = None,
    url: str | None = None,
    adapter: str = "python",
) -> Callable[..., Any]:
    """Wrap a sync or async callable so it cannot run until agentd allows it."""
    tool = name or _tool_name(fn)

    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def async_wrapped(*args: Any, **kwargs: Any) -> Any:
            authorize_tool(
                tool,
                actor=actor,
                target=_target_from_args(args, kwargs),
                command=_command_from_args(args, kwargs),
                url=url,
                adapter=adapter,
                arguments=_arguments_from_args(args, kwargs),
            )
            return await fn(*args, **kwargs)

        return async_wrapped

    @functools.wraps(fn)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        authorize_tool(
            tool,
            actor=actor,
            target=_target_from_args(args, kwargs),
            command=_command_from_args(args, kwargs),
            url=url,
            adapter=adapter,
            arguments=_arguments_from_args(args, kwargs),
        )
        return fn(*args, **kwargs)

    return wrapped
