from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from agentctl.cli import main
from agentctl.wagr import GATE_INSTALLS, GATE_REPOS, GATE_RETAINED, record_install, record_repo, report


def test_wagr_gate_is_local_and_measurable(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    clock = datetime(2026, 8, 29, tzinfo=timezone.utc)
    for i in range(GATE_INSTALLS):
        record_install(root, at=(clock + timedelta(days=i % 3)).isoformat(), kind="test")
    for i in range(GATE_REPOS):
        if i < GATE_RETAINED:
            first = clock - timedelta(days=40)
            last = first + timedelta(days=31)
        else:
            first = clock - timedelta(days=2)
            last = clock
        record_repo(root, f"repo-{i}", at=first.isoformat())
        record_repo(root, f"repo-{i}", at=last.isoformat())
    payload = report(root, now=clock.isoformat())
    assert payload["metric"] == "WAGR"
    assert payload["network"] is False
    assert payload["installs"] == GATE_INSTALLS
    assert payload["repos"] == GATE_REPOS
    assert payload["retained"] == GATE_RETAINED
    assert payload["met"] is True
    assert payload["missing"] == []
    assert payload["gate"]["cared_about_findings"] == 5
    assert payload["gate"]["second_repo_users"] == 3
    assert payload["gate"]["qualitative"] is True


def test_wagr_cli_records_init_and_reports_shortfall(tmp_path: Path, capsys) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    capsys.readouterr()
    code = main(["--root", str(root), "wagr"])
    captured = capsys.readouterr()
    assert code == 1
    assert "WAGR" in captured.out
    assert "installs" in captured.out
    assert '"network": false' in captured.out
