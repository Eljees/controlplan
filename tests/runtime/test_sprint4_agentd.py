from __future__ import annotations

from pathlib import Path

from agentd import AgentRuntime, handle_claude_code_pre_tool_use, handle_mcp_tool_call
from control_kernel.workspace import Workspace


def _granted(tmp_path: Path, *, must_confirm: bool = False) -> tuple[Workspace, str]:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(
        principal=coder,
        capability_id=cap,
        grantor=owner,
        must_confirm=must_confirm,
    )
    return ws, coder


def test_denied_tool_never_executes(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    ran = {"n": 0}

    def execute() -> str:
        ran["n"] += 1
        return "ran"

    runtime = AgentRuntime(ws)
    result = runtime.intercept(coder, "read_file", None, "session:occ-1", execute=execute)
    assert result["executed"] is False
    assert result["decision"].outcome == "deny"
    assert ran["n"] == 0


def test_allow_executes_once_and_records_provenance(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    runtime = AgentRuntime(ws)
    result = runtime.intercept(
        coder,
        "read_file",
        None,
        "session:occ-1",
        execute=lambda: "ok",
        task_id="task:password-reset-218",
        file="src/reset.py",
        commit="abc123",
        requirement="token single-use",
    )
    assert result["executed"] is True
    assert result["result"] == "ok"
    assert result["decision"].outcome == "allow"
    assert result["decision"].why is not None
    line = ws.provenance_path.read_text(encoding="utf-8")
    assert "agent:coder" in line
    assert "task:password-reset-218" in line


def test_confirm_does_not_execute(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path, must_confirm=True)
    ran = {"n": 0}
    runtime = AgentRuntime(ws)
    result = runtime.intercept(
        coder, "read_file", None, "session:occ-1", execute=lambda: ran.__setitem__("n", 1)
    )
    assert result["decision"].outcome == "confirm"
    assert result["executed"] is False
    assert ran["n"] == 0


def test_mcp_adapter_maps_kernel_decision(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    runtime = AgentRuntime(ws)
    payload = handle_mcp_tool_call(
        runtime,
        {"actor": coder, "tool": "read_file", "occurrence": "session:occ-1"},
    )
    assert payload["outcome"] == "allow"
    assert payload["executed"] is True
    assert payload["why"]["grantor"] == "user:owner"


def test_claude_code_pre_tool_use_deny_allow_ask(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "deny")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    runtime = AgentRuntime(ws)
    denied = handle_claude_code_pre_tool_use(
        runtime, {"actor": coder, "tool_name": "read_file"}
    )
    assert denied["permissionDecision"] == "deny"

    allow_ws, allow_coder = _granted(tmp_path / "allow")
    allowed = handle_claude_code_pre_tool_use(
        AgentRuntime(allow_ws),
        {
            "actor": allow_coder,
            "tool_name": "read_file",
            "tool_input": {"file_path": "README.md"},
            "occurrence": "session:occ-2",
        },
    )
    assert allowed["permissionDecision"] == "allow"

    confirm_ws, confirm_coder = _granted(tmp_path / "confirm", must_confirm=True)
    asked = handle_claude_code_pre_tool_use(
        AgentRuntime(confirm_ws),
        {"actor": confirm_coder, "tool_name": "read_file", "occurrence": "session:occ-3"},
    )
    assert asked["permissionDecision"] == "ask"


def test_bind_derives_file_and_commit_when_omitted(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    runtime = AgentRuntime(ws)
    result = runtime.intercept(
        coder,
        "read_file",
        "src/reset.py",
        "session:occ-bind",
        execute=lambda: "ok",
    )
    assert result["stages"]["bind"]["file"] == "src/reset.py"
    assert result["stages"]["bind"]["commit"]

