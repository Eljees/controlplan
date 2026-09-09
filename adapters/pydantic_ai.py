"""PydanticAI wrapper. Does not import pydantic_ai; duck-types Tool / Agent / toolsets."""

from __future__ import annotations

from typing import Any, Iterable

from adapters.gate import _tool_name, gate_callable


def wrap_pydantic_tool(
    tool: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    """Gate a ``@agent.tool`` callable or a PydanticAI ``Tool`` object."""
    name = _tool_name(tool)
    if callable(tool) and not any(hasattr(tool, attr) for attr in ("function", "fn", "call")):
        return gate_callable(tool, name=name, actor=actor, url=url, adapter="pydantic_ai")
    for attr in ("function", "fn", "call", "_run"):
        original = getattr(tool, attr, None)
        if callable(original):
            setattr(
                tool,
                attr,
                gate_callable(original, name=name, actor=actor, url=url, adapter="pydantic_ai"),
            )
    return tool


def wrap_pydantic_tools(
    tools: Iterable[Any],
    *,
    actor: str | None = None,
    url: str | None = None,
) -> list[Any]:
    return [wrap_pydantic_tool(tool, actor=actor, url=url) for tool in tools]


def _gate_tool_collection(collection: Any, *, actor: str | None, url: str | None) -> None:
    if isinstance(collection, dict):
        for name, tool in list(collection.items()):
            collection[name] = wrap_pydantic_tool(tool, actor=actor, url=url)
    elif isinstance(collection, list):
        collection[:] = wrap_pydantic_tools(collection, actor=actor, url=url)


def wrap_pydantic_agent(
    agent: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    """Gate tools already registered on a PydanticAI ``Agent`` (including ``@agent.tool``)."""
    tools = getattr(agent, "tools", None)
    if tools:
        _gate_tool_collection(tools, actor=actor, url=url)
    function_tools = getattr(agent, "_function_tools", None)
    if function_tools:
        _gate_tool_collection(function_tools, actor=actor, url=url)
    for toolset in getattr(agent, "toolsets", None) or ():
        for attr in ("tools", "_tools"):
            collection = getattr(toolset, attr, None)
            if collection:
                _gate_tool_collection(collection, actor=actor, url=url)
    function_toolset = getattr(agent, "_function_toolset", None)
    if function_toolset is not None:
        for attr in ("tools", "_tools"):
            collection = getattr(function_toolset, attr, None)
            if collection:
                _gate_tool_collection(collection, actor=actor, url=url)
    return agent
