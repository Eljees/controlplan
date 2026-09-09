"""LangChain tool wrapper. Does not import langchain; duck-types BaseTool / StructuredTool."""

from __future__ import annotations

from typing import Any, Iterable

from adapters.gate import _tool_name, gate_callable


def wrap_langchain_tool(
    tool: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
    adapter: str = "langchain",
) -> Any:
    """Gate ``func`` / ``coroutine`` / ``_run`` / ``_arun`` / ``invoke`` on a LangChain tool."""
    name = _tool_name(tool)
    for attr in ("func", "coroutine", "_run", "_arun", "invoke", "ainvoke"):
        original = getattr(tool, attr, None)
        if callable(original):
            setattr(tool, attr, gate_callable(original, name=name, actor=actor, url=url, adapter=adapter))
    return tool


def wrap_langchain_tools(
    tools: Iterable[Any],
    *,
    actor: str | None = None,
    url: str | None = None,
    adapter: str = "langchain",
) -> list[Any]:
    return [wrap_langchain_tool(tool, actor=actor, url=url, adapter=adapter) for tool in tools]
