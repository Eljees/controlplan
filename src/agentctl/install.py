from __future__ import annotations

import json
from pathlib import Path
from shlex import quote
import sys
from typing import Any

DEFAULT_AGENTD = "http://127.0.0.1:8745"
DEFAULT_ACTOR = "agent:coder"
_PYTHON = sys.executable or "python3"
_CLAUDE_MODULE = "adapters.claude_code.pre_tool_use"
_CLAUDE_POST_MODULE = "adapters.claude_code.post_tool_use"
_MCP_MODULE = "adapters.mcp.stdio"
_CURSOR_MODULE = "adapters.cursor.hook"
_CURSOR_REPORT_MODULE = "adapters.cursor.report"
_CURSOR_EVENTS = ("preToolUse", "beforeShellExecution", "beforeMCPExecution")
_CURSOR_AFTER_EVENTS = ("afterFileEdit", "afterShellExecution")


def _load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8")) or {}


def _dump_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2) + "\n"
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return path
    path.write_text(text, encoding="utf-8")
    return path


def classify_write(path: Path, writer) -> tuple[Path, str]:
    before = path.read_text(encoding="utf-8") if path.exists() else None
    written = writer()
    target = written if isinstance(written, Path) else path
    after = target.read_text(encoding="utf-8") if target.exists() else ""
    if before is None:
        return target, "created"
    return target, "unchanged" if before == after else "updated"


def combine_actions(actions: list[str]) -> str:
    if not actions or all(item == "unchanged" for item in actions):
        return "unchanged"
    if any(item == "updated" for item in actions):
        return "updated"
    return "created"


def file_action(path: Path, after: str) -> str:
    before = path.read_text(encoding="utf-8") if path.exists() else None
    if before is None:
        return "created"
    if before == after:
        return "unchanged"
    return "updated"


def detect_adapters(cwd: Path | None = None) -> dict[str, str]:
    root = Path(cwd) if cwd is not None else Path.cwd()
    found: dict[str, str] = {}
    if (root / ".claude" / "settings.json").exists() or (Path.home() / ".claude" / "settings.json").exists():
        found["Claude Code"] = "CONTROLLED"
    if (root / ".cursor" / "hooks.json").exists() or (Path.home() / ".cursor" / "hooks.json").exists():
        found["Cursor"] = "CONTROLLED"
    if (root / "mcp.json").exists() or (root / ".mcp.json").exists():
        found["MCP"] = "CONTROLLED"
    if (root / ".vscode" / "mcp.json").exists():
        found["Copilot"] = "EXPERIMENTAL"
    if (root / ".cline" / "mcp.json").exists():
        found["Cline"] = "EXPERIMENTAL"
    if (root / ".roo" / "mcp.json").exists():
        found["Roo"] = "EXPERIMENTAL"
    if (root / ".vscode" / "control-plan.json").exists():
        found["Control Plan"] = "INSTALLED"
    return found


def uninstall_claude_hook(target_dir: str | Path) -> str:
    path = Path(target_dir) / "settings.json"
    if not path.exists():
        return "unchanged"
    existing = _load_json(path)
    hooks = existing.get("hooks") or {}
    changed = False
    for key in ("PreToolUse", "PostToolUse"):
        if key in hooks:
            hooks.pop(key, None)
            changed = True
    if not hooks:
        existing.pop("hooks", None)
    else:
        existing["hooks"] = hooks
    if not changed:
        return "unchanged"
    if existing:
        _dump_json(path, existing)
    else:
        path.unlink()
    return "removed"


def uninstall_cursor_hooks(target_dir: str | Path) -> str:
    directory = Path(target_dir)
    changed = False
    hooks_path = directory / "hooks.json"
    if hooks_path.exists():
        hooks_path.unlink()
        changed = True
    mcp = directory / "mcp.json"
    if mcp.exists() and "adapters.mcp.stdio" in mcp.read_text(encoding="utf-8"):
        mcp.unlink()
        changed = True
    return "removed" if changed else "unchanged"


def uninstall_mcp_stdio(target_dir: str | Path) -> str:
    path = Path(target_dir) / "mcp.json"
    if not path.exists():
        return "unchanged"
    existing = _load_json(path)
    servers = existing.get("mcpServers") or {}
    if "agentd" not in servers:
        return "unchanged"
    servers.pop("agentd", None)
    if servers:
        existing["mcpServers"] = servers
        _dump_json(path, existing)
    else:
        path.unlink()
    return "removed"


def uninstall_ide_panel(target_dir: str | Path) -> str:
    path = Path(target_dir) / "control-plan.json"
    if not path.exists():
        return "unchanged"
    path.unlink()
    return "removed"


def _hook_command(
    agentd_url: str,
    actor: str,
    module: str,
    *,
    token_file: str | Path | None = None,
) -> str:
    """Shell-safe hook line. Quotes the interpreter so paths with spaces work."""
    env = f"AGENTD_URL={quote(agentd_url)} AGENTD_ACTOR={quote(actor)}"
    if token_file:
        env = f"{env} AGENTD_TOKEN_FILE={quote(str(token_file))}"
    return f"{env} {quote(_PYTHON)} -m {module}"


def _stdio_server(
    agentd_url: str,
    *,
    actor: str = DEFAULT_ACTOR,
    vscode: bool = False,
    extra: dict[str, Any] | None = None,
    token_file: str | Path | None = None,
) -> dict[str, Any]:
    env = {"AGENTD_URL": agentd_url, "AGENTD_ACTOR": actor}
    if token_file:
        env["AGENTD_TOKEN_FILE"] = str(token_file)
    entry: dict[str, Any] = {
        "command": _PYTHON,
        "args": ["-m", _MCP_MODULE],
        "env": env,
    }
    if vscode:
        entry = {"type": "stdio", **entry}
    if extra:
        entry.update(extra)
    return entry


def _upsert_server(
    path: Path,
    *,
    agentd_url: str,
    collection_key: str,
    actor: str = DEFAULT_ACTOR,
    vscode: bool = False,
    extra: dict[str, Any] | None = None,
    token_file: str | Path | None = None,
) -> Path:
    existing = _load_json(path)
    servers = existing.setdefault(collection_key, {})
    servers["agentd"] = _stdio_server(
        agentd_url, actor=actor, vscode=vscode, extra=extra, token_file=token_file
    )
    return _dump_json(path, existing)


def install_claude_hook(
    target_dir: str | Path,
    *,
    agentd_url: str = DEFAULT_AGENTD,
    actor: str = DEFAULT_ACTOR,
    token_file: str | Path | None = None,
) -> Path:
    """Write Claude Code PreToolUse (fail closed) and PostToolUse (best-effort) hooks."""
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    settings_path = directory / "settings.json"
    existing: dict = {}
    if settings_path.exists():
        existing = json.loads(settings_path.read_text(encoding="utf-8")) or {}
    command = _hook_command(agentd_url, actor, _CLAUDE_MODULE, token_file=token_file)
    post_command = _hook_command(agentd_url, actor, _CLAUDE_POST_MODULE, token_file=token_file)
    hooks = existing.setdefault("hooks", {})
    hooks["PreToolUse"] = [
        {
            "matcher": "*",
            "hooks": [{"type": "command", "command": command}],
        }
    ]
    hooks["PostToolUse"] = [
        {
            "matcher": "*",
            "hooks": [{"type": "command", "command": post_command}],
        }
    ]
    text = json.dumps(existing, indent=2) + "\n"
    if settings_path.exists() and settings_path.read_text(encoding="utf-8") == text:
        return settings_path
    settings_path.write_text(text, encoding="utf-8")
    return settings_path


def install_mcp_stdio(
    target_dir: str | Path,
    *,
    agentd_url: str = DEFAULT_AGENTD,
    actor: str = DEFAULT_ACTOR,
    token_file: str | Path | None = None,
) -> Path:
    """Write an MCP stdio server config gated by agentd."""
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    return _upsert_server(
        directory / "mcp.json",
        agentd_url=agentd_url,
        collection_key="mcpServers",
        actor=actor,
        token_file=token_file,
    )


def install_cursor_hooks(
    target_dir: str | Path,
    *,
    agentd_url: str = DEFAULT_AGENTD,
    actor: str = DEFAULT_ACTOR,
    token_file: str | Path | None = None,
) -> list[Path]:
    """Write Cursor ``hooks.json`` (fail closed) and ``mcp.json`` gated by agentd."""
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    hooks_path = directory / "hooks.json"
    existing: dict = {}
    if hooks_path.exists():
        existing = json.loads(hooks_path.read_text(encoding="utf-8")) or {}
    existing["version"] = existing.get("version") or 1
    hooks = existing.setdefault("hooks", {})
    command = _hook_command(agentd_url, actor, _CURSOR_MODULE, token_file=token_file)
    report = _hook_command(agentd_url, actor, _CURSOR_REPORT_MODULE, token_file=token_file)
    entry = {"command": command, "failClosed": True}
    after = {"command": report, "failClosed": False}
    for event in _CURSOR_EVENTS:
        hooks[event] = [entry]
    for event in _CURSOR_AFTER_EVENTS:
        hooks[event] = [after]
    text = json.dumps(existing, indent=2) + "\n"
    if not (hooks_path.exists() and hooks_path.read_text(encoding="utf-8") == text):
        hooks_path.write_text(text, encoding="utf-8")
    mcp_path = install_mcp_stdio(directory, agentd_url=agentd_url, actor=actor, token_file=token_file)
    return [hooks_path, mcp_path]


def install_ide_panel(target_dir: str | Path, *, root: str = ".agentcontrol") -> Path:
    """Write a Control Plan panel pointer. The extension shells out to agentctl; no TypeScript joins."""
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "cli": "agentctl",
        "root": root,
        "extension": "extensions/control-plan",
        "commands": {
            "watch": ["watch", "--format", "json"],
            "explain_requirement": ["explain", "--requirement"],
            "explain_file": ["explain", "--file"],
            "hunk": ["hunk", "--file"],
            "handoff": ["handoff"],
        },
        "note": "Watcher of watch / explain / hunk. Does not call authorize().",
    }
    return _dump_json(directory / "control-plan.json", payload)


def install_vscode_mcp(
    target_dir: str | Path,
    *,
    agentd_url: str = DEFAULT_AGENTD,
    actor: str = DEFAULT_ACTOR,
    user: bool = False,
    token_file: str | Path | None = None,
) -> list[Path]:
    """Write VS Code Copilot MCP config. Chat reads ``servers`` in ``.vscode/mcp.json``; Agent Host / Copilot CLI read ``mcpServers`` in ``.mcp.json`` or ``~/.copilot/mcp-config.json``."""
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    if user:
        return [
            _upsert_server(
                directory / "mcp-config.json",
                agentd_url=agentd_url,
                collection_key="mcpServers",
                actor=actor,
                token_file=token_file,
            )
        ]
    vscode_path = _upsert_server(
        directory / "mcp.json",
        agentd_url=agentd_url,
        collection_key="servers",
        actor=actor,
        vscode=True,
        token_file=token_file,
    )
    workspace = directory.parent if directory.name == ".vscode" else directory
    copilot_path = _upsert_server(
        workspace / ".mcp.json",
        agentd_url=agentd_url,
        collection_key="mcpServers",
        actor=actor,
        token_file=token_file,
    )
    return [vscode_path, copilot_path]


def install_cline_mcp(
    target_dir: str | Path,
    *,
    agentd_url: str = DEFAULT_AGENTD,
    actor: str = DEFAULT_ACTOR,
    settings_name: str = "mcp.json",
    token_file: str | Path | None = None,
) -> Path:
    """Write Cline ``mcpServers`` config. Leave ``autoApprove`` empty so Cline still confirms; agentd still gates."""
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    return _upsert_server(
        directory / settings_name,
        agentd_url=agentd_url,
        collection_key="mcpServers",
        actor=actor,
        extra={"disabled": False, "autoApprove": []},
        token_file=token_file,
    )


def install_roo_mcp(
    target_dir: str | Path,
    *,
    agentd_url: str = DEFAULT_AGENTD,
    actor: str = DEFAULT_ACTOR,
    token_file: str | Path | None = None,
) -> Path:
    """Write Roo Code project ``.roo/mcp.json``. Leave ``alwaysAllow`` empty so Roo still confirms; agentd still gates."""
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    return _upsert_server(
        directory / "mcp.json",
        agentd_url=agentd_url,
        collection_key="mcpServers",
        actor=actor,
        extra={"disabled": False, "alwaysAllow": []},
        token_file=token_file,
    )
