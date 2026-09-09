from __future__ import annotations

from pathlib import Path

from agentctl.cli import main


def test_readme_path_needs_no_docker(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("AGENTCTL_DAEMON_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("AGENTCTL_DAEMON_DRY", "1")
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    root = tmp_path / "control"
    hooks = tmp_path / "hooks"
    assert main(["--root", str(root), "init", "--yes"]) == 0
    assert main(["daemon", "install"]) == 0
    assert main(["--root", str(root), "install", "--claude", "--dir", str(hooks), "--no-smoke"]) == 0
    assert main(
        [
            "--root",
            str(root),
            "doctor",
            "--hook-dir",
            str(hooks),
            "--no-sidecar",
            "--no-import-check",
        ]
    ) in {0, 1}
    out = capsys.readouterr().out
    assert "docker" not in out.lower() or "not required" in out.lower()
    assert (hooks / "settings.json").is_file()
    assert main(["--root", str(root), "uninstall", "--claude", "--dir", str(hooks)]) == 0
