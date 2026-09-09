from __future__ import annotations

import os
import subprocess
from pathlib import Path

import yaml

from agentctl.checkpoint import list_checkpoints, restore_checkpoint, save_checkpoint
from agentctl.cli import main
from agentctl.task_lifecycle import sync_contract
from agentctl.verify import load_task_contract
from control_kernel.workspace import Workspace


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "agentctl"
    env["GIT_AUTHOR_EMAIL"] = "agentctl@local"
    env["GIT_COMMITTER_NAME"] = "agentctl"
    env["GIT_COMMITTER_EMAIL"] = "agentctl@local"
    return env


def _git(repo: Path, *args: str) -> None:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=_git_env(),
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout


def _repo(tmp_path: Path) -> tuple[Workspace, Path]:
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "app.py").write_text("v1\n", encoding="utf-8")
    _git(repo, "init")
    _git(repo, "config", "user.email", "agentctl@local")
    _git(repo, "config", "user.name", "agentctl")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "init")
    ws = Workspace(repo / "ws")
    path = repo / "task.yaml"
    doc = {
        "apiVersion": "agentcontrol.io/v1",
        "kind": "TaskContract",
        "metadata": {"id": "task:password-reset"},
        "spec": {
            "assigned_to": {"agent": "coder"},
            "objective": "reset passwords",
            "required": ["existing sessions revoked"],
            "occurrence": "session:cp-1",
        },
    }
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    contract = load_task_contract(path)
    sync_contract(ws.records, contract, path.read_text(encoding="utf-8"))
    ws.records.upsert_finding(
        {
            "id": "F-1",
            "severity": "HIGH",
            "category": "session",
            "path": "app.py",
            "expected": "revoked",
            "observed": "live",
        }
    )
    (ws.root / "keys").mkdir(exist_ok=True)
    (ws.root / "keys" / "secret").write_text("do-not-copy\n", encoding="utf-8")
    (ws.root / "policy-state.json").write_text("{}\n", encoding="utf-8")
    return ws, repo


def test_checkpoint_save_restores_files_not_keys(tmp_path: Path) -> None:
    ws, repo = _repo(tmp_path)
    (repo / "app.py").write_text("v2-dirty\n", encoding="utf-8")
    saved = save_checkpoint(ws, repo=repo, name="before-drift", actor="agent:coder")
    assert saved["id"] == "checkpoint:before-drift"
    assert saved["keys_copied"] is False
    assert saved["policy_copied"] is False
    dest = ws.root / "checkpoints" / saved["id"]
    assert dest.is_dir()
    assert not (dest / "keys").exists()
    assert not list(dest.rglob("secret"))
    assert not (dest / "policy-state.json").exists()
    (repo / "app.py").write_text("v3-later\n", encoding="utf-8")
    ws.records.upsert_task_contract(
        "task:password-reset",
        "changed",
        status="changed",
        occurrence="session:cp-1",
        assigned_agent="agent:coder",
    )
    restored = restore_checkpoint(ws, saved["id"], repo=repo, actor="agent:coder")
    assert restored["keys_copied"] is False
    assert (repo / "app.py").read_text(encoding="utf-8") == "v2-dirty\n"
    assert (ws.root / "keys" / "secret").read_text(encoding="utf-8") == "do-not-copy\n"
    row = ws.records.get_task_row("task:password-reset")
    assert row is not None
    assert row["status"] != "changed"
    assert ws.records.get_finding("F-1") is not None
    types = [event["type"] for event in ws.records.list_session_events(limit=50)]
    assert "checkpoint.saved" in types
    assert "checkpoint.restored" in types
    with ws.records._tx() as conn:
        count = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
    assert count == 0


def test_checkpoint_cli_list(tmp_path: Path, capsys) -> None:
    ws, repo = _repo(tmp_path)
    save_checkpoint(ws, repo=repo, name="one")
    code = main(["--root", str(ws.root), "checkpoint", "list"])
    assert code == 0
    text = capsys.readouterr().out
    assert "checkpoint:one" in text
    assert list_checkpoints(ws)


def test_checkpoint_unknown_restore(tmp_path: Path, capsys) -> None:
    Workspace(tmp_path / "ws")
    code = main(["--root", str(tmp_path / "ws"), "checkpoint", "restore", "missing"])
    assert code == 1
    assert "unknown checkpoint" in capsys.readouterr().out
