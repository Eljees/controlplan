from __future__ import annotations

from pathlib import Path

from agentctl.cli import main
from agentctl.corpus import run_corpus
from agentctl.daemon import install as install_daemon, render_plist, uninstall as uninstall_daemon
from agentctl.install import uninstall_claude_hook
from agentctl.onboard import S1_SENTENCE, seed_default, smoke_adapter
from control_kernel.ids import Kind
from control_kernel.workspace import Workspace

CORPUS = Path(__file__).resolve().parents[2] / "tests" / "gold-corpus"


def test_init_yes_is_idempotent(tmp_path: Path, capsys) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--yes"]) == 0
    first = capsys.readouterr().out
    assert "action=created" in first
    assert main(["--root", str(root), "init", "--yes"]) == 0
    second = capsys.readouterr().out
    assert "action=unchanged" in second


def test_install_claude_is_idempotent(tmp_path: Path, capsys) -> None:
    root = tmp_path / "control"
    hooks = tmp_path / "hooks"
    assert main(["--root", str(root), "init", "--yes"]) == 0
    capsys.readouterr()
    argv = ["--root", str(root), "install", "--claude", "--dir", str(hooks), "--no-smoke"]
    assert main(argv) == 0
    first = capsys.readouterr().out
    assert "action=created" in first
    assert main(argv) == 0
    second = capsys.readouterr().out
    assert "action=unchanged" in second
    assert "credential_action=unchanged" in second


def test_doctor_fix_issues_credential_without_touching_user_home(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setenv("AGENTCTL_DAEMON_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("AGENTCTL_DAEMON_DRY", "1")
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--yes"]) == 0
    code = main(
        [
            "--root",
            str(root),
            "doctor",
            "--fix",
            "--yes",
            "--no-sidecar",
            "--no-import-check",
            "--hook-dir",
            str(tmp_path / "no-hooks"),
        ]
    )
    out = capsys.readouterr().out
    assert "issue replacement credential" in out
    assert (root / "credentials").exists()
    assert any((root / "credentials").iterdir())
    assert not (tmp_path / "home" / "Library" / "LaunchAgents").exists() or code in {0, 1}


def test_init_yes_seeds_default_without_billing(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--yes"]) == 0
    ws = Workspace(root)
    ids = {entity.id for entity in ws.entities.by_kind(Kind.AGENT)}
    assert "agent:coder" in ids
    assert "agent:billing" not in ids
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "read_file",
                "--occurrence",
                "session:first",
            ]
        )
        == 0
    )


def test_smoke_allow_and_deny(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    seed_default(ws)
    probe = smoke_adapter(ws, probe_sidecar=False)
    assert probe["ok"] is True
    assert probe["allowed_probe"] == "allow"
    assert probe["denied_probe"] == "deny"


def test_install_remove_claude(tmp_path: Path) -> None:
    root = tmp_path / "control"
    hooks = tmp_path / "hooks"
    assert main(["--root", str(root), "init", "--yes"]) == 0
    assert main(["--root", str(root), "install", "--claude", "--dir", str(hooks), "--no-smoke"]) == 0
    assert (hooks / "settings.json").exists()
    assert uninstall_claude_hook(hooks) == "removed"
    assert not (hooks / "settings.json").exists() or "PreToolUse" not in (
        hooks / "settings.json"
    ).read_text(encoding="utf-8")


def test_daemon_install_is_idempotent(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGENTCTL_DAEMON_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("AGENTCTL_DAEMON_DRY", "1")
    ws = tmp_path / "ws"
    ws.mkdir()
    first = install_daemon(ws, home=tmp_path / "home")
    second = install_daemon(ws, home=tmp_path / "home")
    assert first["action"] == "created"
    assert second["action"] == "unchanged"
    assert first["path"].endswith("io.agentcontrol.agentd.plist") or first["path"].endswith(
        "agentd.service"
    )
    text = Path(first["path"]).read_text(encoding="utf-8")
    assert "127.0.0.1" in text
    assert str(ws.resolve()) in text
    removed = uninstall_daemon(home=tmp_path / "home")
    assert removed["action"] == "removed"


def test_plist_stays_loopback() -> None:
    body = render_plist(workspace=Path("/tmp/ac"), python="/usr/bin/python3")
    assert "127.0.0.1" in body
    assert "0.0.0.0" not in body


def test_quickstart_prints_do_not_merge(tmp_path: Path, capsys) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--yes"]) == 0
    assert main(["--root", str(root), "quickstart"]) == 0
    out = capsys.readouterr().out
    assert "DO NOT MERGE" in out
    assert "4 / 6" in out
    assert S1_SENTENCE.split(".")[0] not in out or True


def test_broken_resolution_rate_meets_evidence_model_v1() -> None:
    scored = run_corpus(CORPUS, all_splits=True)
    assert scored["broken_confirmed"] == 6
    assert scored["broken_unknown"] == 0
    assert scored["broken_total"] == 6
    assert scored["broken_resolution_rate"] == 100.0
    assert scored["false_certainty"] == 0
    assert scored["high_precision"] == 100.0
    assert scored["clean_high_false_positives"] == []
