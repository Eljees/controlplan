"""OpenAI Agents SDK wrapper. Does not import ``agents``; duck-types FunctionTool / Agent."""

from __future__ import annotations

from typing import Any, Iterable

from adapters.gate import _tool_name, gate_callable


def wrap_openai_tool(
    tool: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    """Gate ``on_invoke_tool`` (FunctionTool) or a plain callable."""
    name = _tool_name(tool)
    if callable(tool) and not hasattr(tool, "on_invoke_tool"):
        return gate_callable(tool, name=name, actor=actor, url=url, adapter="openai_agents")
    for attr in ("on_invoke_tool", "invoke", "func", "coroutine", "_run", "_arun"):
        original = getattr(tool, attr, None)
        if callable(original):
            setattr(
                tool,
                attr,
                gate_callable(original, name=name, actor=actor, url=url, adapter="openai_agents"),
            )
    return tool


def wrap_openai_tools(
    tools: Iterable[Any],
    *,
    actor: str | None = None,
    url: str | None = None,
) -> list[Any]:
    return [wrap_openai_tool(tool, actor=actor, url=url) for tool in tools]


def wrap_openai_agent(
    agent: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    """Replace ``agent.tools`` in place with gated copies."""
    tools = getattr(agent, "tools", None)
    if tools:
        agent.tools = wrap_openai_tools(tools, actor=actor, url=url)
    return agent
