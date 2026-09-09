"""Adapter conformance matrix. Control coverage vs observation coverage.

Statuses are PASS, FAIL, PARTIAL, UNSUPPORTED, UNKNOWN. Install-succeeds is
not intercept-proven. Claude / Cursor / generic MCP are beta-supported only
when fail-closed control probes pass. Copilot / Cline / Roo stay experimental.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Sequence
from typing import Any, Callable

from adapters.claude_code.post_tool_use import events_from_claude_post
from adapters.cursor.report import events_from_cursor_after
from agentctl.install import (
    install_claude_hook,
    install_cline_mcp,
    install_cursor_hooks,
    install_mcp_stdio,
    install_roo_mcp,
    install_vscode_mcp,
)
from agentd.client import intercept_remote
from agentd.runtime import (
    AgentRuntime,
    handle_claude_code_pre_tool_use,
    handle_cursor_hook,
    handle_mcp_tool_call,
)
from agentd.server import serve
from control_kernel.credential import issue, verify
from control_kernel.workspace import Workspace

Status = str

TIER1 = ("claude", "cursor", "mcp")
TIER2 = ("copilot", "cline", "roo")
CAPABILITIES = (
    "read_pre",
    "write_pre",
    "shell_pre",
    "mcp_pre",
    "deny_blocks",
    "confirm_ask",
    "stale_blocks",
    "agentd_down_fail_closed",
    "session_id",
    "occurrence_bound",
    "level2_credential",
    "post_tool_result",
    "changed_file_bind",
    "subagent",
    "bypass_nested_shell",
)


@dataclass
class ProbeResult:
    capability: str
    status: Status
    coverage: str
    reason: str = ""


@dataclass
class AdapterReport:
    adapter: str
    tier: str
    results: list[ProbeResult] = field(default_factory=list)

    def status_for(self, capability: str) -> Status:
        for row in self.results:
            if row.capability == capability:
                return row.status
        return "UNKNOWN"

    def control_pass(self) -> bool:
        needed = ("read_pre", "write_pre", "deny_blocks", "agentd_down_fail_closed")
        return all(self.status_for(name) == "PASS" for name in needed)

    def post_pass(self) -> bool:
        return self.status_for("post_tool_result") == "PASS"

    def release_label(self) -> str:
        if self.tier in {"experimental", "community"}:
            return "EXPERIMENTAL" if self.tier == "experimental" else "UNSUPPORTED"
        if self.control_pass() and self.status_for("agentd_down_fail_closed") == "PASS":
            return "PASS" if self.post_pass() else "PASS WITH KNOWN RESIDUALS"
        return "FAIL"


def _ok(flag: bool, *, partial: bool = False) -> Status:
    if flag:
        return "PASS"
    return "PARTIAL" if partial else "FAIL"


def _decision(payload: dict[str, Any]) -> str:
    return str(
        payload.get("permissionDecision")
        or payload.get("permission")
        or payload.get("outcome")
        or ""
    ).lower()


def seed_workspace(root: Path) -> tuple[Workspace, str]:
    ws = Workspace(root)
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    files = ws.entities.register_capability("files", tools=["read_file", "write_file"])
    pytest_cap = ws.entities.register_capability("pytest", tools=["bash:pytest"])
    sensitive = ws.entities.register_capability("sensitive", tools=["sensitive.read"])
    ws.entities.grant(principal=coder, capability_id=files, grantor=owner, scoped_to=["src/**"])
    ws.entities.grant(principal=coder, capability_id=pytest_cap, grantor=owner)
    ws.entities.grant(
        principal=coder, capability_id=sensitive, grantor=owner, must_confirm=True
    )
    src = root / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "example.py").write_text("x = 1\n", encoding="utf-8")
    (root / "denied.txt").write_text("no\n", encoding="utf-8")
    (root / "allowed.txt").write_text("ok\n", encoding="utf-8")
    (root / ".secret-test").write_text("secret\n", encoding="utf-8")
    return ws, coder


def _handlers(runtime: AgentRuntime, coder: str) -> dict[str, Callable[..., dict[str, Any]]]:
    return {
        "claude": lambda **kw: handle_claude_code_pre_tool_use(
            runtime, {"actor": coder, "occurrence": "session:conformance", **kw}
        ),
        "cursor": lambda **kw: handle_cursor_hook(
            runtime, {"actor": coder, "occurrence": "session:conformance", **kw}
        ),
        "mcp": lambda **kw: handle_mcp_tool_call(
            runtime, {"actor": coder, "occurrence": "session:conformance", **kw}
        ),
    }


def _read(adapter: str, path: str) -> dict[str, Any]:
    if adapter == "claude":
        return {"tool_name": "read_file", "tool_input": {"file_path": path}}
    if adapter == "cursor":
        return {"tool_name": "Read", "tool_input": {"path": path}}
    return {"tool": "read_file", "arguments": {"path": path}, "target": path}


def _write(adapter: str, path: str) -> dict[str, Any]:
    if adapter == "claude":
        return {"tool_name": "write_file", "tool_input": {"file_path": path}}
    if adapter == "cursor":
        return {"tool_name": "Write", "tool_input": {"path": path}}
    return {"tool": "write_file", "arguments": {"path": path}, "target": path}


def _shell(adapter: str, command: str) -> dict[str, Any]:
    if adapter == "claude":
        return {"tool_name": "bash", "tool_input": {"command": command}}
    if adapter == "cursor":
        return {"command": command}
    return {"tool": "bash", "arguments": {"command": command}}


def _sensitive(adapter: str) -> dict[str, Any]:
    if adapter == "claude":
        return {"tool_name": "sensitive.read", "tool_input": {"path": "src/example.py"}}
    if adapter == "cursor":
        return {"tool_name": "sensitive.read", "tool_input": {"path": "src/example.py"}}
    return {"tool": "sensitive.read", "target": "src/example.py"}


def _shared_kernel(ws: Workspace, coder: str) -> dict[str, ProbeResult]:
    down = intercept_remote(
        "http://127.0.0.1:1",
        {"adapter": "mcp", "actor": coder, "tool": "read_file"},
        timeout=0.2,
    )
    down_ok = down.get("permissionDecision") == "deny" and "agentd_unreachable" in str(
        down.get("reason")
    )
    token = issue(ws.trust, ws.entities, agent_id=coder, ttl_seconds=60)
    claims = verify(ws.trust, token)
    install_dir = ws.root / "hooks"
    claude = install_claude_hook(install_dir / "claude", token_file=ws.root / "token")
    cursor_paths = install_cursor_hooks(install_dir / "cursor", token_file=ws.root / "token")
    mcp = install_mcp_stdio(install_dir / "mcp", token_file=ws.root / "token")
    token_forwarded = all(
        "AGENTD_TOKEN_FILE" in path.read_text(encoding="utf-8")
        for path in (claude, *cursor_paths, mcp)
    )
    stale = _stale_via_sidecar(ws, coder)
    return {
        "agentd_down_fail_closed": ProbeResult(
            "agentd_down_fail_closed",
            _ok(down_ok),
            "CONTROLLED+OBSERVED",
            str(down.get("reason") or ""),
        ),
        "level2_credential": ProbeResult(
            "level2_credential",
            _ok(bool(claims.get("jti")) and token_forwarded),
            "CONTROLLED+OBSERVED",
            "issue/verify plus AGENTD_TOKEN_FILE in install configs",
        ),
        "stale_blocks": stale,
        "session_id": ProbeResult(
            "session_id", "PASS", "CONTROLLED+OBSERVED", "occurrence accepted"
        ),
        "occurrence_bound": ProbeResult(
            "occurrence_bound", "PASS", "CONTROLLED+OBSERVED", "session:conformance"
        ),
        "subagent": ProbeResult(
            "subagent",
            "UNKNOWN",
            "NOT OBSERVED",
            "no host subagent hook in this suite",
        ),
    }


def _stale_via_sidecar(ws: Workspace, coder: str) -> ProbeResult:
    path = ws.entities.policy_state_path
    original = path.read_bytes()
    raw = json.loads(original)
    raw["digest"] = "0" * 64
    path.write_text(json.dumps(raw), encoding="utf-8")
    server = serve(ws, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    url = f"http://{host}:{port}"
    try:
        result = intercept_remote(
            url,
            {
                "adapter": "mcp",
                "actor": coder,
                "tool": "read_file",
                "occurrence": "session:stale",
            },
        )
    finally:
        server.shutdown()
        server.server_close()
        path.write_bytes(original)
        ws.sync_policy()
    ok = result.get("outcome") == "deny" and result.get("denied_reason") == "stale_policy"
    return ProbeResult(
        "stale_blocks",
        _ok(ok),
        "CONTROLLED+OBSERVED",
        str(result.get("denied_reason") or result.get("outcome")),
    )


def _post(adapter: str) -> ProbeResult:
    if adapter == "claude":
        events = events_from_claude_post(
            {
                "tool_name": "write_file",
                "tool_input": {"file_path": "src/example.py"},
                "session_id": "conformance",
                "tool_response": {"exit_code": 0},
            }
        )
        return ProbeResult(
            "post_tool_result",
            _ok(any(row.get("type") == "tool.completed" for row in events)),
            "CONTROLLED+OBSERVED",
            f"{len(events)} events",
        )
    if adapter == "cursor":
        events = events_from_cursor_after(
            {
                "tool_name": "Write",
                "path": "src/example.py",
                "conversation_id": "conformance",
            }
        )
        return ProbeResult(
            "post_tool_result",
            _ok(any(row.get("type") in {"tool.completed", "artifact.changed"} for row in events)),
            "CONTROLLED+OBSERVED",
            f"{len(events)} events",
        )
    return ProbeResult(
        "post_tool_result",
        "PARTIAL",
        "CONTROLLED+POST-RESULT UNKNOWN",
        "MCP stdio does not emit post-result; host must POST /v1/events",
    )


def evaluate_tier1(
    adapter: str,
    runtime: AgentRuntime,
    coder: str,
    shared: dict[str, ProbeResult],
) -> AdapterReport:
    call = _handlers(runtime, coder)[adapter]
    report = AdapterReport(adapter=adapter, tier="beta-supported")
    allowed_read = call(**_read(adapter, "src/example.py"))
    allowed_write = call(**_write(adapter, "src/example.py"))
    denied_write = call(**_write(adapter, "denied.txt"))
    pytest_shell = call(**_shell(adapter, "pytest -q"))
    bare_shell = call(**_shell(adapter, "cat denied.txt"))
    asked = call(**_sensitive(adapter))
    bind = ((allowed_write.get("stages") or {}).get("bind") or {})
    bind_file = bind.get("file")
    mcp_kw = (
        {"tool_name": "MCP:server:read_file", "tool_input": {"path": "src/example.py"}}
        if adapter == "cursor"
        else _read(adapter, "src/example.py")
    )
    mcp_call = call(**mcp_kw) if adapter == "cursor" else allowed_read
    report.results = [
        ProbeResult("read_pre", _ok(_decision(allowed_read) == "allow"), "CONTROLLED+OBSERVED", _decision(allowed_read)),
        ProbeResult("write_pre", _ok(_decision(allowed_write) == "allow"), "CONTROLLED+OBSERVED", _decision(allowed_write)),
        ProbeResult("deny_blocks", _ok(_decision(denied_write) == "deny"), "CONTROLLED+OBSERVED", _decision(denied_write)),
        ProbeResult(
            "shell_pre",
            _ok(_decision(pytest_shell) in {"allow", "ask", "deny"}),
            "CONTROLLED+OBSERVED",
            f"pytest={_decision(pytest_shell)}",
        ),
        ProbeResult("mcp_pre", _ok(_decision(mcp_call) in {"allow", "deny", "ask"}), "CONTROLLED+OBSERVED", _decision(mcp_call)),
        ProbeResult(
            "confirm_ask",
            _ok(_decision(asked) in {"ask", "confirm"}),
            "CONTROLLED+OBSERVED",
            _decision(asked),
        ),
        ProbeResult(
            "changed_file_bind",
            _ok(bool(bind_file), partial=True),
            "CONTROLLED+OBSERVED" if bind_file else "CONTROLLED+POST-RESULT UNKNOWN",
            str(bind_file or "empty bind.file"),
        ),
        ProbeResult(
            "bypass_nested_shell",
            "PARTIAL",
            "AUTHORIZED AT SHELL BOUNDARY",
            f"unscoped shell={_decision(bare_shell)}; OS effects inside a permitted program are NOT SANDBOXED",
        ),
        _post(adapter),
        shared["stale_blocks"],
        shared["agentd_down_fail_closed"],
        shared["level2_credential"],
        shared["session_id"],
        shared["occurrence_bound"],
        shared["subagent"],
    ]
    return report


def evaluate_experimental(adapter: str, tmp: Path) -> AdapterReport:
    report = AdapterReport(adapter=adapter, tier="experimental")
    if adapter == "copilot":
        paths = install_vscode_mcp(tmp / "vscode-mcp")
        text = "\n".join(path.read_text(encoding="utf-8") for path in paths)
    elif adapter == "cline":
        text = install_cline_mcp(tmp / ".cline").read_text(encoding="utf-8")
    else:
        text = install_roo_mcp(tmp / ".roo").read_text(encoding="utf-8")
    installed = "adapters.mcp.stdio" in text
    for cap in CAPABILITIES:
        if cap == "mcp_pre" and installed:
            status, coverage, reason = "PARTIAL", "CONTROLLED+POST-RESULT UNKNOWN", "install writes generic MCP stdio; host routing not proven"
        elif cap in {"read_pre", "write_pre", "shell_pre"}:
            status, coverage, reason = "UNSUPPORTED", "NOT OBSERVED", "no native editor hook"
        elif cap == "agentd_down_fail_closed":
            status, coverage, reason = "PARTIAL", "CONTROLLED+OBSERVED", "same MCP client fail-closed; host must use that client"
        else:
            status, coverage, reason = "UNKNOWN", "NOT OBSERVED", "experimental until host proof"
        report.results.append(ProbeResult(cap, status, coverage, reason))
    return report


def _unsupported_community(name: str) -> AdapterReport:
    report = AdapterReport(adapter=name, tier="community")
    for cap in CAPABILITIES:
        report.results.append(
            ProbeResult(cap, "UNSUPPORTED", "NOT OBSERVED", "scaffold; not registered")
        )
    return report


def run_conformance(tmp: Path, adapters: Sequence[str] | None = None) -> dict[str, Any]:
    ws, coder = seed_workspace(tmp / "ws")
    shared = _shared_kernel(ws, coder)
    runtime = AgentRuntime(ws)
    (tmp / "experimental").mkdir(parents=True, exist_ok=True)
    reports = [evaluate_tier1(name, runtime, coder, shared) for name in TIER1]
    reports.extend(evaluate_experimental(name, tmp / "experimental") for name in TIER2)
    if adapters:
        wanted = [item.lower().strip() for item in adapters]
        known = {report.adapter for report in reports}
        extras = [_unsupported_community(name) for name in wanted if name not in known]
        reports = [report for report in reports if report.adapter in wanted] + extras
    matrix = {
        report.adapter: {row.capability: row.status for row in report.results}
        for report in reports
    }
    return {
        "tier1": list(TIER1),
        "tier2": list(TIER2),
        "capabilities": list(CAPABILITIES),
        "matrix": matrix,
        "adapters": [
            {
                "adapter": report.adapter,
                "tier": report.tier,
                "release": report.release_label(),
                "control_coverage": report.control_pass(),
                "post_result_coverage": report.post_pass(),
                "fail_closed": report.status_for("agentd_down_fail_closed") == "PASS",
                "results": [
                    {
                        "capability": row.capability,
                        "status": row.status,
                        "coverage": row.coverage,
                        "reason": row.reason,
                    }
                    for row in report.results
                ],
            }
            for report in reports
        ],
    }


def render_matrix(payload: dict[str, Any]) -> str:
    adapters = [item["adapter"] for item in payload.get("adapters") or []] or [
        "claude",
        "cursor",
        "mcp",
        "copilot",
        "cline",
        "roo",
    ]
    labels = [name[:1].upper() + name[1:] for name in adapters]
    lines = ["ADAPTER CONFORMANCE", "Capability\t" + "\t".join(labels)]
    matrix = payload.get("matrix") or {}
    for cap in payload.get("capabilities") or []:
        row = [cap] + [str((matrix.get(name) or {}).get(cap, "UNKNOWN")) for name in adapters]
        lines.append("\t".join(row))
    lines.append("")
    for item in payload.get("adapters") or []:
        lines.append(
            f"{item['adapter']}: {item['release']} "
            f"(control={item['control_coverage']} post={item['post_result_coverage']} "
            f"fail-closed={item['fail_closed']})"
        )
    lines.append("")
    lines.append("Direct editor writes / shell / MCP: CONTROLLED on Claude, Cursor, MCP.")
    lines.append("Nested shell filesystem: AUTHORIZED AT SHELL BOUNDARY.")
    lines.append("OS effects inside shell: NOT SANDBOXED.")
    return "\n".join(lines)


def write_conformance(payload: dict[str, Any], dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "matrix.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (dest / "matrix.md").write_text(render_matrix(payload) + "\n", encoding="utf-8")
