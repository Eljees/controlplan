from __future__ import annotations

from types import SimpleNamespace

import pytest

from adapters.aider import wrap_aider_coder
from adapters.autogen import register_gated_function, wrap_autogen_executor, wrap_autogen_function
from adapters.crewai import wrap_crew, wrap_crew_tool
from adapters.gate import ToolDenied, gate_callable
from adapters.langchain import wrap_langchain_tool
from adapters.langgraph import wrap_langgraph_tools
from adapters.openai_agents import wrap_openai_agent, wrap_openai_tool
from adapters.pydantic_ai import wrap_pydantic_agent, wrap_pydantic_tool


def test_gate_callable_deny_does_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    ran = {"n": 0}

    def boom() -> str:
        ran["n"] += 1
        return "ran"

    monkeypatch.setattr(
        "adapters.gate.intercept_remote",
        lambda url, payload: {"outcome": "deny", "reason": "no_authorization", "allowed": False},
    )
    wrapped = gate_callable(boom, name="bash", actor="agent:coder")
    with pytest.raises(ToolDenied):
        wrapped()
    assert ran["n"] == 0


def test_gate_callable_allow_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "adapters.gate.intercept_remote",
        lambda url, payload: {"outcome": "allow", "allowed": True},
    )
    wrapped = gate_callable(lambda value: f"ok:{value}", name="read_file", actor="agent:coder")
    assert wrapped("x") == "ok:x"


def test_langchain_and_langgraph_wrap(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def fake_remote(url: str, payload: dict) -> dict:
        seen.append(payload["adapter"])
        assert payload["tool"] == "search"
        return {"outcome": "allow", "allowed": True}

    monkeypatch.setattr("adapters.gate.intercept_remote", fake_remote)

    class Tool:
        name = "search"

        def invoke(self, query: str) -> str:
            return query.upper()

    tool = wrap_langchain_tool(Tool(), actor="agent:coder")
    assert tool.invoke("hi") == "HI"
    graph_tools = wrap_langgraph_tools([Tool()], actor="agent:coder")
    assert graph_tools[0].invoke("ok") == "OK"
    assert seen == ["langchain", "langgraph"]


def test_openai_agents_and_crewai_wrap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "adapters.gate.intercept_remote",
        lambda url, payload: {"outcome": "allow", "allowed": True},
    )

    class FunctionTool:
        name = "lookup"

        def on_invoke_tool(self, ctx: object, value: str) -> str:
            return f"found:{value}"

    tool = wrap_openai_tool(FunctionTool(), actor="agent:coder")
    assert tool.on_invoke_tool(None, "a") == "found:a"
    agent = wrap_openai_agent(SimpleNamespace(tools=[FunctionTool()]), actor="agent:coder")
    assert agent.tools[0].on_invoke_tool(None, "b") == "found:b"

    class CrewTool:
        name = "scrape"

        def _run(self, url: str) -> str:
            return f"got:{url}"

    crew_tool = wrap_crew_tool(CrewTool(), actor="agent:coder")
    assert crew_tool._run("https://example") == "got:https://example"
    crew = wrap_crew(SimpleNamespace(agents=[SimpleNamespace(tools=[CrewTool()])]), actor="agent:coder")
    assert crew.agents[0].tools[0]._run("u") == "got:u"


def test_framework_wrappers_fail_closed_on_deny(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "adapters.gate.intercept_remote",
        lambda url, payload: {"outcome": "deny", "reason": "no_authorization"},
    )

    class Tool:
        name = "write_file"

        def _run(self, path: str) -> str:
            return path

    with pytest.raises(ToolDenied):
        wrap_langchain_tool(Tool(), actor="agent:coder")._run("secret.env")
    with pytest.raises(ToolDenied):
        wrap_crew_tool(Tool(), actor="agent:coder")._run("secret.env")
    with pytest.raises(ToolDenied):
        wrap_openai_tool(Tool(), actor="agent:coder")._run("secret.env")


def test_aider_autogen_pydantic_wrap(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def fake_remote(url: str, payload: dict) -> dict:
        seen.append(payload["adapter"])
        return {"outcome": "allow", "allowed": True}

    monkeypatch.setattr("adapters.gate.intercept_remote", fake_remote)

    class IO:
        def write_text(self, path: str, content: str) -> str:
            return f"{path}:{content}"

    class Commands:
        def cmd_run(self, command: str) -> str:
            return f"ran:{command}"

    coder = wrap_aider_coder(SimpleNamespace(io=IO(), commands=Commands()), actor="agent:coder")
    assert coder.io.write_text("a.py", "x") == "a.py:x"
    assert coder.commands.cmd_run("ls") == "ran:ls"

    def lookup(query: str) -> str:
        return query.upper()

    gated = wrap_autogen_function(lookup, name="lookup", actor="agent:coder")
    assert gated("hi") == "HI"
    executor = wrap_autogen_executor(SimpleNamespace(_function_map={"lookup": lookup}), actor="agent:coder")
    assert executor._function_map["lookup"]("ok") == "OK"

    registered: list[object] = []

    def register_function(fn, **kwargs):
        registered.append((fn, kwargs))

    def add(a: int, b: int) -> int:
        return a + b

    register_gated_function(
        register_function,
        add,
        caller="assistant",
        executor="user",
        name="add",
        description="add two numbers",
        actor="agent:coder",
    )
    assert registered[0][1]["name"] == "add"
    assert registered[0][0](1, 2) == 3

    class Tool:
        name = "search"

        def function(self, query: str) -> str:
            return query

    tool = wrap_pydantic_tool(Tool(), actor="agent:coder")
    assert tool.function("q") == "q"
    agent = wrap_pydantic_agent(
        SimpleNamespace(
            tools=[Tool()],
            _function_toolset=SimpleNamespace(tools={"search": Tool()}),
        ),
        actor="agent:coder",
    )
    assert agent.tools[0].function("z") == "z"
    assert agent._function_toolset.tools["search"].function("z") == "z"
    assert seen.count("aider") == 2
    assert "autogen" in seen
    assert "pydantic_ai" in seen


def test_aider_autogen_pydantic_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "adapters.gate.intercept_remote",
        lambda url, payload: {"outcome": "deny", "reason": "no_authorization"},
    )
    ran = {"n": 0}

    def boom(path: str) -> str:
        ran["n"] += 1
        return path

    with pytest.raises(ToolDenied):
        wrap_aider_coder(SimpleNamespace(io=SimpleNamespace(write_text=boom))).io.write_text("secret.env")
    with pytest.raises(ToolDenied):
        wrap_autogen_function(boom, name="write_file")("secret.env")
    with pytest.raises(ToolDenied):
        wrap_pydantic_tool(boom)("secret.env")
    assert ran["n"] == 0
