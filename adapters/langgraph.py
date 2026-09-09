"""LangGraph tool wrapper. Graphs use the same tool objects as LangChain."""

from __future__ import annotations

from typing import Any, Iterable

from adapters.langchain import wrap_langchain_tool, wrap_langchain_tools


def wrap_langgraph_tools(
    tools: Iterable[Any],
    *,
    actor: str | None = None,
    url: str | None = None,
) -> list[Any]:
    """Gate tools before they are passed to ``ToolNode`` / ``create_react_agent``."""
    return wrap_langchain_tools(tools, actor=actor, url=url, adapter="langgraph")


def wrap_langgraph_tool(
    tool: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    return wrap_langchain_tool(tool, actor=actor, url=url, adapter="langgraph")
