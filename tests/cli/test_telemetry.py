from __future__ import annotations

import json
from pathlib import Path

from agentctl.cli import main
from agentctl.wagr import export_partner, record_install, record_repo
from control_kernel.workspace import Workspace


def test_telemetry_default_off(tmp_path: Path, capsys) -> None:
    ws = Workspace(tmp_path / "ws")
    code = main(["--root", str(ws.root), "telemetry", "status"])
    out = capsys.readouterr().out
    assert code == 0
    assert "OFF" in out
    assert "ON" not in out.split("Telemetry:")[1][:10]


def test_telemetry_enable_records_uuid_not_paths(tmp_path: Path, capsys) -> None:
    ws = Workspace(tmp_path / "ws")
    code = main(["--root", str(ws.root), "telemetry", "enable"])
    out = capsys.readouterr().out
    assert code == 0
    assert "ON" in out
    payload = json.loads((ws.root / "telemetry.json").read_text(encoding="utf-8"))
    assert payload["enabled"] is True
    assert payload["installation_id"]
    text = json.dumps(payload)
    assert "src/" not in text
    assert "findings" not in payload


def test_wagr_partner_export_hashes_repos(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    record_install(ws.root)
    record_repo(ws.root, "/secret/path/to/repo")
    bundle = export_partner(ws.root)
    assert bundle["network"] is False
    assert "/secret" not in json.dumps(bundle)
    assert bundle["repo_hashes"][0]["repo_hash"]
    assert bundle["installs"] == 1
