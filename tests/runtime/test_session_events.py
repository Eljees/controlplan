from __future__ import annotations

import json
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from adapters.claude_code.post_tool_use import events_from_claude_post
from adapters.cursor.report import events_from_cursor_after
from agentctl.cli import main
from agentd import AgentRuntime
from agentd.client import report_events_remote
from agentd.server import serve
from control_kernel.workspace import Workspace


def _granted(tmp_path: Path) -> tuple[Workspace, str]:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("read_file", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    return ws, coder


def test_intercept_emits_request_and_decision(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    result = AgentRuntime(ws).intercept(coder, "read_file", "src/auth.py", "session:live-1")
    assert result["decision"].outcome == "allow"
    types = [row["type"] for row in ws.records.list_session_events(session="session:live-1")]
    assert "session.started" in types
    assert "tool.requested" in types
    assert "authorization.decided" in types
    assert "tool.completed" not in types


def test_local_execute_emits_completion(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    AgentRuntime(ws).intercept(
        coder,
        "read_file",
        "src/auth.py",
        "session:exec-1",
        execute=lambda: {"ok": True, "exit_code": 0},
        file="src/auth.py",
    )
    types = [row["type"] for row in ws.records.list_session_events(session="session:exec-1")]
    assert "tool.completed" in types
    assert "artifact.changed" in types


def test_deny_still_records_timeline(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    result = AgentRuntime(ws).intercept(coder, "write_file", "src/x.py", "session:deny-1")
    assert result["decision"].outcome == "deny"
    events = ws.records.list_session_events(session="session:deny-1")
    decided = [row for row in events if row["type"] == "authorization.decided"]
    assert decided
    assert decided[0]["payload"]["decision"] == "DENY"


def test_recorder_exception_does_not_change_outcome(tmp_path: Path, monkeypatch) -> None:
    ws, coder = _granted(tmp_path)

    def boom(*_args, **_kwargs):
        raise RuntimeError("recorder down")

    monkeypatch.setattr("control_kernel.events.emit_intercept_timeline", boom)
    result = AgentRuntime(ws).intercept(coder, "read_file", None, "session:ok")
    assert result["decision"].outcome == "allow"
    assert result["executed"] is True


def test_events_endpoint_ingests_without_authorize(tmp_path: Path) -> None:
    ws, coder = _granted(tmp_path)
    server = serve(ws, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    url = f"http://{host}:{port}"
    try:
        reported = report_events_remote(
            url,
            {
                "actor": coder,
                "events": [
                    {
                        "type": "tool.completed",
                        "tool": "bash:pytest",
                        "target": "tests/auth",
                        "occurrence": "session:live-1",
                        "exit_code": 1,
                    }
                ],
            },
        )
        try:
            urlopen(
                Request(
                    url + "/v1/events",
                    data=json.dumps({"type": "not.a.real.event"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                ),
                timeout=2,
            )
            bad: dict | None = None
        except HTTPError as exc:
            bad = json.loads(exc.read().decode("utf-8"))
    finally:
        server.shutdown()
        server.server_close()
    assert reported.get("count") == 1
    types = [row["type"] for row in ws.records.list_session_events(session="session:live-1")]
    assert "tool.completed" in types
    assert bad is not None
    assert "error" in bad


def test_post_tool_adapters_normalize_completion() -> None:
    claude = events_from_claude_post(
        {
            "session_id": "c1",
            "tool_name": "Write",
            "tool_input": {"file_path": "src/auth.py"},
            "tool_response": {"ok": True},
        }
    )
    assert claude[0]["type"] == "tool.completed"
    assert any(row["type"] == "artifact.changed" for row in claude)
    cursor = events_from_cursor_after(
        {
            "conversation_id": "u1",
            "file_path": "src/session.py",
            "tool_name": "Write",
        }
    )
    assert cursor[0]["occurrence"] == "session:u1"
    assert any(row["type"] == "artifact.changed" for row in cursor)


def test_watch_snapshot_and_cli(tmp_path: Path, capsys) -> None:
    ws, coder = _granted(tmp_path)
    AgentRuntime(ws).intercept(coder, "read_file", "src/auth.py", "session:watch-1")
    code = main(["--root", str(tmp_path / "ws"), "watch", "--session", "session:watch-1"])
    assert code == 0
    text = capsys.readouterr().out
    assert "AGENT CONTROL" in text
    assert "session:watch-1" in text
    assert "ALLOW" in text
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "watch",
            "--session",
            "session:watch-1",
            "--format",
            "json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["session"] == "session:watch-1"
    assert payload["live"]


def test_hunk_endpoint_is_observer(tmp_path: Path) -> None:
    ws, _coder = _granted(tmp_path)
    server = serve(ws, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    url = f"http://{host}:{port}"
    try:
        from agentd.client import hunk_remote

        note = hunk_remote(url, "billing/invoices.py")
        assert note.get("ok") is True or note.get("action")
        assert note.get("action") in {"accept", "reject", "confirm"}
        with ws.records._tx() as conn:
            count = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
        assert count == 0
    finally:
        server.shutdown()
