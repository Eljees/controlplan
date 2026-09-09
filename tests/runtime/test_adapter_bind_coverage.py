from __future__ import annotations

from pathlib import Path

import pytest

from adapters.gate import gate_callable
from adapters.langchain import wrap_langchain_tool
from adapters.mcp.stdio import handle_jsonrpc
from agentd.runtime import (
    AgentRuntime,
    handle_claude_code_pre_tool_use,
    handle_cursor_hook,
    handle_mcp_tool_call,
)
from control_kernel.workspace import Workspace


def _granted(tmp_path: Path) -> tuple[Workspace, str]:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    return ws, coder


def _assert_bind(stages: dict, *, file: str) -> None:
    bind = stages["bind"]
    assert bind["file"] == file
    assert bind["commit"]


def test_claude_bind_file_and_commit(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    result = handle_claude_code_pre_tool_use(
        AgentRuntime(ws),
        {
            "actor": coder,
            "tool_name": "read_file",
            "tool_input": {"file_path": "src/reset.py"},
            "occurrence": "session:claude-bind",
        },
    )
    _assert_bind(result["stages"], file="src/reset.py")


def test_claude_bind_from_path_when_file_path_omitted(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    result = handle_claude_code_pre_tool_use(
        AgentRuntime(ws),
        {
            "actor": coder,
            "tool_name": "read_file",
            "tool_input": {"path": "README.md"},
            "occurrence": "session:claude-path",
        },
    )
    _assert_bind(result["stages"], file="README.md")


def test_cursor_bind_file_and_commit(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    result = handle_cursor_hook(
        AgentRuntime(ws),
        {
            "actor": coder,
            "tool_name": "Read",
            "tool_input": {"path": "src/app.py"},
            "occurrence": "session:cursor-bind",
        },
    )
    _assert_bind(result["stages"], file="src/app.py")


def test_mcp_bind_from_arguments_without_file_field(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    result = handle_mcp_tool_call(
        AgentRuntime(ws),
        {
            "actor": coder,
            "tool": "read_file",
            "occurrence": "session:mcp-bind",
            "arguments": {"path": "src/reset.py"},
        },
    )
    _assert_bind(result["stages"], file="src/reset.py")


def test_mcp_stdio_payload_sets_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    runtime = AgentRuntime(ws)
    seen: dict = {}

    def fake_remote(url: str, payload: dict) -> dict:
        seen["payload"] = dict(payload)
        payload = dict(payload)
        payload["actor"] = coder
        payload["occurrence"] = payload.get("occurrence") or "session:stdio-bind"
        result = handle_mcp_tool_call(runtime, payload)
        seen["result"] = result
        return result

    monkeypatch.setattr("adapters.mcp.stdio.intercept_remote", fake_remote)
    reply = handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"file_path": "src/a.py"}},
        },
        url="http://127.0.0.1:8745",
    )
    assert seen["payload"]["file"] == "src/a.py"
    assert reply is not None and "error" not in reply
    _assert_bind(seen["result"]["stages"], file="src/a.py")


def test_python_gate_bind_file_and_commit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    runtime = AgentRuntime(ws)
    seen: dict = {}

    def fake_remote(url: str, payload: dict) -> dict:
        payload = dict(payload)
        payload["actor"] = coder
        payload["occurrence"] = payload.get("occurrence") or "session:gate-bind"
        seen["payload"] = payload
        result = handle_mcp_tool_call(runtime, payload)
        seen["result"] = result
        return result

    monkeypatch.setattr("adapters.gate.intercept_remote", fake_remote)

    def read_file(path: str) -> str:
        return path

    wrapped = gate_callable(read_file, name="read_file", actor=coder, adapter="python")
    assert wrapped("src/reset.py") == "src/reset.py"
    assert seen["payload"]["file"] == "src/reset.py"
    _assert_bind(seen["result"]["stages"], file="src/reset.py")


def test_langchain_wrapper_bind_via_gate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    runtime = AgentRuntime(ws)
    seen: dict = {}

    def fake_remote(url: str, payload: dict) -> dict:
        payload = dict(payload)
        payload["actor"] = coder
        payload["occurrence"] = payload.get("occurrence") or "session:lc-bind"
        seen["payload"] = payload
        result = handle_mcp_tool_call(runtime, payload)
        seen["result"] = result
        return result

    monkeypatch.setattr("adapters.gate.intercept_remote", fake_remote)

    class Tool:
        name = "read_file"

        def _run(self, path: str) -> str:
            return path

    wrap_langchain_tool(Tool(), actor=coder)._run("src/app.py")
    assert seen["payload"]["adapter"] == "langchain"
    assert seen["payload"]["file"] == "src/app.py"
    _assert_bind(seen["result"]["stages"], file="src/app.py")


def test_bind_commit_without_inventing_a_file(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    result = AgentRuntime(ws).intercept(
        coder,
        "web_search",
        None,
        "session:no-path",
    )
    assert result["stages"]["bind"]["file"] is None
    assert result["stages"]["bind"]["commit"]


def test_bind_does_not_treat_urls_or_commands_as_files(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    runtime = AgentRuntime(ws)
    url = runtime.intercept(
        coder,
        "web_fetch",
        "https://example.com/reset",
        "session:url",
    )
    assert url["stages"]["bind"]["file"] is None
    assert url["stages"]["bind"]["commit"]
    cmd = runtime.intercept(
        coder,
        "bash",
        None,
        "session:cmd",
        command="git status",
    )
    assert cmd["stages"]["bind"]["file"] is None
    assert cmd["stages"]["bind"]["commit"]
