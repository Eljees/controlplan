from __future__ import annotations

import threading
from pathlib import Path

from agentctl.collect import load_app
from agentctl.http_probe import collect_from_http, serve_app
from agentctl.workflow import run_auth_lifecycle, run_workflow
from control_kernel.workspace import Workspace

APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"
CONTRACT = Path(__file__).resolve().parents[1] / "fixtures" / "contracts" / "task-password-reset.yaml"


def test_http_probe_fails_the_same_required_behaviors_as_in_process() -> None:
    app = load_app(APP)
    server = serve_app(app, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    try:
        outcome = collect_from_http(
            f"http://{host}:{port}",
            contract_path=CONTRACT,
            app_root=APP,
        )
    finally:
        server.shutdown()
        server.server_close()
    assert outcome["result"] == "FAIL"
    assert "existing sessions revoked" in outcome["failed"]
    assert "http-probe" in outcome["collectors"]


def test_auth_lifecycle_persists_workflow_states(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    app = load_app(APP)
    result = run_auth_lifecycle(app, ws.records)
    assert result["states"] == [
        "start",
        "signup",
        "verify",
        "login",
        "logout",
        "reset",
        "suspend",
        "reactivate",
        "delete",
    ]
    path = ws.records.workflow_path("auth-lifecycle")
    assert ("start", "signup") in path
    assert ("login", "logout") in path
    assert ("logout", "reset") in path
    assert result["evidence"]["login allowed before verify"] is True
    assert result["evidence"]["email verified"] is True
    assert result["evidence"]["login allowed after suspend"] is False


def test_named_workflow_runner_rejects_unknown_packs(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    app = load_app(APP)
    result = run_workflow("auth-lifecycle", app, ws.records)
    assert result["workflow"] == "auth-lifecycle"
    tenant = run_workflow("tenant-isolation", app, ws.records)
    assert tenant["workflow"] == "tenant-isolation"
    assert tenant["result"] == "FAIL"
    try:
        run_workflow("billing-lifecycle", app)
        raise AssertionError("unknown workflow must fail closed")
    except KeyError:
        pass
