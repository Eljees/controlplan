"""CrewAI tool wrapper. Does not import crewai; duck-types BaseTool / Crew / Agent."""

from __future__ import annotations

from typing import Any, Iterable

from adapters.gate import _tool_name, gate_callable


def wrap_crew_tool(
    tool: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    """Gate ``_run`` / ``run`` / ``invoke`` on a CrewAI tool."""
    name = _tool_name(tool)
    for attr in ("_run", "run", "invoke", "func"):
        original = getattr(tool, attr, None)
        if callable(original):
            setattr(
                tool,
                attr,
                gate_callable(original, name=name, actor=actor, url=url, adapter="crewai"),
            )
    return tool


def wrap_crew_tools(
    tools: Iterable[Any],
    *,
    actor: str | None = None,
    url: str | None = None,
) -> list[Any]:
    return [wrap_crew_tool(tool, actor=actor, url=url) for tool in tools]


def wrap_crew_agent(
    agent: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    tools = getattr(agent, "tools", None)
    if tools:
        agent.tools = wrap_crew_tools(tools, actor=actor, url=url)
    return agent


def wrap_crew(
    crew: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    """Gate every agent's tools on a Crew."""
    agents = getattr(crew, "agents", None) or []
    for agent in agents:
        wrap_crew_agent(agent, actor=actor, url=url)
    return crew
