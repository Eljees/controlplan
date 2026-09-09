from __future__ import annotations

from pathlib import Path

import json
import shlex

from adapters.cursor.hook import cursor_intercept_fields, decision_to_cursor, map_cursor_tool
from agentctl.cli import main
from agentctl.doctor import _interpreter_and_module, _mcp_commands
from agentctl import install as install_mod
from agentctl.install import (
    install_claude_hook,
    install_cline_mcp,
    install_cursor_hooks,
    install_mcp_stdio,
    install_roo_mcp,
    install_vscode_mcp,
)
from agentd import AgentRuntime
from agentd.runtime import handle_cursor_hook
from control_kernel.workspace import Workspace


def test_intercept_exposes_named_stages(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    result = AgentRuntime(ws).intercept(coder, "read_file", None, "session:s")
    assert result["stages"]["ground"]["source"] == "caller"
    assert result["stages"]["filter"]["engine"] == "authorize"
    assert result["stages"]["intercept"]["outcome"] == "allow"
    assert result["stages"]["bind"]["executed"] is True


def test_install_claude_and_mcp_write_local_config(tmp_path: Path) -> None:
    claude = install_claude_hook(tmp_path / ".claude")
    mcp = install_mcp_stdio(tmp_path)
    assert "PreToolUse" in claude.read_text(encoding="utf-8")
    assert "PostToolUse" in claude.read_text(encoding="utf-8")
    assert "adapters.claude_code.pre_tool_use" in claude.read_text(encoding="utf-8")
    assert "adapters.claude_code.post_tool_use" in claude.read_text(encoding="utf-8")
    assert "AGENTD_ACTOR=agent:coder" in claude.read_text(encoding="utf-8")
    assert "PYTHONPATH" not in claude.read_text(encoding="utf-8")
    assert "adapters.mcp.stdio" in mcp.read_text(encoding="utf-8")
    assert "AGENTD_ACTOR" in mcp.read_text(encoding="utf-8")
    assert "PYTHONPATH" not in mcp.read_text(encoding="utf-8")
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "install",
            "--claude",
            "--mcp",
            "--dir",
            str(tmp_path / "hooks"),
        ]
    )
    assert code == 0
    assert (tmp_path / "hooks" / "settings.json").exists()
    assert (tmp_path / "hooks" / "mcp.json").exists()
    assert "AGENTD_TOKEN_FILE" in (tmp_path / "hooks" / "settings.json").read_text(encoding="utf-8")
    assert "AGENTD_TOKEN_FILE" in (tmp_path / "hooks" / "mcp.json").read_text(encoding="utf-8")


def test_install_cursor_writes_hooks_and_mcp(tmp_path: Path) -> None:
    hooks, mcp = install_cursor_hooks(tmp_path / ".cursor")
    text = hooks.read_text(encoding="utf-8")
    assert "adapters.cursor.hook" in text
    assert "AGENTD_ACTOR=agent:coder" in text
    assert "failClosed" in text
    assert "preToolUse" in text
    assert "beforeShellExecution" in text
    assert "beforeMCPExecution" in text
    assert "afterFileEdit" in text
    assert "afterShellExecution" in text
    assert "adapters.cursor.report" in text
    assert "PYTHONPATH" not in text
    assert "adapters.mcp.stdio" in mcp.read_text(encoding="utf-8")
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "install",
            "--cursor",
            "--dir",
            str(tmp_path / "cursor-hooks"),
        ]
    )
    assert code == 0
    assert (tmp_path / "cursor-hooks" / "hooks.json").exists()
    assert (tmp_path / "cursor-hooks" / "mcp.json").exists()


def test_install_and_doctor_keep_interpreter_paths_with_spaces(
    tmp_path: Path, monkeypatch
) -> None:
    spaced = tmp_path / "Desktop files" / "python3.11"
    spaced.parent.mkdir()
    spaced.write_text("", encoding="utf-8")
    monkeypatch.setattr(install_mod, "_PYTHON", str(spaced))

    claude = install_claude_hook(tmp_path / ".claude")
    hooks, mcp = install_cursor_hooks(tmp_path / ".cursor")

    claude_cmd = json.loads(claude.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0][
        "hooks"
    ][0]["command"]
    cursor_cmd = json.loads(hooks.read_text(encoding="utf-8"))["hooks"]["preToolUse"][0][
        "command"
    ]
    after_cmd = json.loads(hooks.read_text(encoding="utf-8"))["hooks"]["afterFileEdit"][0][
        "command"
    ]
    after_entry = json.loads(hooks.read_text(encoding="utf-8"))["hooks"]["afterFileEdit"][0]
    assert after_entry.get("failClosed") is False
    assert str(spaced) in shlex.split(claude_cmd)
    assert str(spaced) in shlex.split(cursor_cmd)
    assert str(spaced) in shlex.split(after_cmd)

    for command in (claude_cmd, cursor_cmd, after_cmd):
        interpreter, module = _interpreter_and_module(command)
        assert interpreter == str(spaced)
        assert module is not None and module.startswith("adapters.")

    mcp_doc = json.loads(mcp.read_text(encoding="utf-8"))
    assert mcp_doc["mcpServers"]["agentd"]["command"] == str(spaced)
    reconstructed = _mcp_commands(mcp)
    assert reconstructed
    interpreter, module = _interpreter_and_module(reconstructed[0])
    assert interpreter == str(spaced)
    assert module == "adapters.mcp.stdio"


def test_cursor_maps_builtin_tools_and_shell() -> None:
    assert map_cursor_tool("Read") == "read_file"
    assert map_cursor_tool("Write") == "write_file"
    assert map_cursor_tool("Shell") == "bash"
    assert map_cursor_tool("MCP:server:custom_tool") == "custom_tool"
    fields = cursor_intercept_fields(
        {"command": "ls src", "cwd": "/tmp/repo", "conversation_id": "abc"}
    )
    assert fields["tool"] == "bash"
    assert fields["command"] == "ls src"
    assert fields["occurrence"] == "session:abc"
    write = cursor_intercept_fields(
        {"tool_name": "Write", "tool_input": {"path": "src/app.py"}}
    )
    assert write["tool"] == "write_file"
    assert write["target"] == "src/app.py"
    assert decision_to_cursor({"outcome": "allow"})["permission"] == "allow"
    assert decision_to_cursor({"outcome": "confirm"})["permission"] == "ask"
    denied = decision_to_cursor({"outcome": "deny", "reason": "no_authorization"})
    assert denied["permission"] == "deny"
    assert "no_authorization" in denied["agent_message"]


def test_cursor_hook_allow_and_deny(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("files", tools=["read_file", "write_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    runtime = AgentRuntime(ws)
    allowed = handle_cursor_hook(
        runtime,
        {
            "actor": coder,
            "tool_name": "Read",
            "tool_input": {"path": "README.md"},
            "occurrence": "session:c1",
        },
    )
    assert allowed["permission"] == "allow"
    denied = handle_cursor_hook(
        runtime,
        {"actor": coder, "command": "rm -rf /", "occurrence": "session:c2"},
    )
    assert denied["permission"] in {"deny", "ask"}
    assert denied["permission"] != "allow"


def test_install_vscode_copilot_writes_servers_and_mcp_json(tmp_path: Path) -> None:
    vscode, copilot = install_vscode_mcp(tmp_path / ".vscode")
    vscode_text = vscode.read_text(encoding="utf-8")
    assert '"servers"' in vscode_text
    assert '"type": "stdio"' in vscode_text
    assert "adapters.mcp.stdio" in vscode_text
    assert "mcpServers" not in vscode_text
    copilot_text = copilot.read_text(encoding="utf-8")
    assert copilot == tmp_path / ".mcp.json"
    assert "mcpServers" in copilot_text
    assert "adapters.mcp.stdio" in copilot_text
    assert _mcp_commands(vscode)
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "install",
            "--copilot",
            "--dir",
            str(tmp_path / "workspace" / ".vscode"),
        ]
    )
    assert code == 0
    assert (tmp_path / "workspace" / ".vscode" / "mcp.json").exists()
    assert (tmp_path / "workspace" / ".mcp.json").exists()
    user_paths = install_vscode_mcp(tmp_path / "copilot-home", user=True)
    user_text = user_paths[0].read_text(encoding="utf-8")
    assert user_paths[0].name == "mcp-config.json"
    assert "mcpServers" in user_text
    assert "adapters.mcp.stdio" in user_text


def test_install_cline_and_roo_leave_auto_approve_empty(tmp_path: Path) -> None:
    cline = install_cline_mcp(tmp_path / ".cline")
    roo = install_roo_mcp(tmp_path / ".roo")
    cline_doc = cline.read_text(encoding="utf-8")
    roo_doc = roo.read_text(encoding="utf-8")
    assert "adapters.mcp.stdio" in cline_doc
    assert "autoApprove" in cline_doc
    assert "[]" in cline_doc
    assert "alwaysAllow" in roo_doc
    assert "adapters.mcp.stdio" in roo_doc
    assert _mcp_commands(cline)
    assert _mcp_commands(roo)
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "install",
            "--cline",
            "--dir",
            str(tmp_path / "cline-hooks"),
        ]
    )
    assert code == 0
    assert (tmp_path / "cline-hooks" / "mcp.json").exists()
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "install",
            "--roo",
            "--dir",
            str(tmp_path / "roo-hooks"),
        ]
    )
    assert code == 0
    assert (tmp_path / "roo-hooks" / "mcp.json").exists()
