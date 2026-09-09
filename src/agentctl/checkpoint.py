"""Checkpoint / rewind of the agent workspace.

Git branch plus copies of task row, findings, and last session seq.
Rewind files and observer sqlite slices — not the signing key, not durable policy.
Never part of authorize().
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from control_kernel.ids import slugify
from control_kernel.time import iso_now
from control_kernel.workspace import Workspace

_DIR = "checkpoints"
_SKIP_NAMES = frozenset(
    {
        "policy-state.json",
        "keys",
        "credentials",
        "trust",
        "mutation.jsonl",
        "mutation.log",
    }
)


class CheckpointError(ValueError):
    """Invalid checkpoint id or missing snapshot."""


def save_checkpoint(
    ws: Workspace,
    *,
    repo: Path | None = None,
    name: str | None = None,
    actor: str | None = None,
) -> dict[str, Any]:
    """Snapshot git HEAD + dirty patch + task/findings/seq. Does not copy keys."""
    repo = Path(repo or _repo_of(ws))
    task = ws.records.latest_task_row()
    findings = ws.records.list_findings()
    session = ws.records.latest_session_id()
    events = (
        ws.records.list_session_events(session=session, limit=1, newest=True) if session else []
    )
    last_seq = int(events[-1]["seq"]) if events else 0
    cid = _checkpoint_id(name)
    dest = _dir(ws) / cid
    dest.mkdir(parents=True, exist_ok=True)
    git = _git_snapshot(repo, cid, dest)
    (dest / "task.json").write_text(json.dumps(task or {}, indent=2, default=str) + "\n", encoding="utf-8")
    (dest / "findings.json").write_text(
        json.dumps(findings, indent=2, default=str) + "\n", encoding="utf-8"
    )
    manifest = {
        "id": cid,
        "at": iso_now(),
        "task": (task or {}).get("id"),
        "session": session,
        "last_seq": last_seq,
        "git": git,
        "actor": actor,
        "policy_copied": False,
        "keys_copied": False,
    }
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8")
    _emit(ws, "checkpoint.saved", manifest, actor=actor, session=session)
    return manifest


def restore_checkpoint(
    ws: Workspace,
    checkpoint_id: str,
    *,
    repo: Path | None = None,
    actor: str | None = None,
) -> dict[str, Any]:
    """Rewind workspace files + task/findings. Durable policy and keys stay."""
    cid = _checkpoint_id(checkpoint_id)
    dest = _dir(ws) / cid
    manifest_path = dest / "manifest.json"
    if not manifest_path.is_file():
        raise CheckpointError(f"unknown checkpoint {cid}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    repo = Path(repo or _repo_of(ws))
    _git_restore(repo, dest, manifest.get("git") or {})
    _restore_task(ws, dest / "task.json")
    _restore_findings(ws, dest / "findings.json")
    restored = {
        **manifest,
        "restored_at": iso_now(),
        "policy_copied": False,
        "keys_copied": False,
    }
    _emit(
        ws,
        "checkpoint.restored",
        restored,
        actor=actor,
        session=manifest.get("session"),
    )
    return restored


def list_checkpoints(ws: Workspace) -> list[dict[str, Any]]:
    root = _dir(ws)
    if not root.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    for path in sorted(root.glob("*/manifest.json")):
        try:
            rows.append(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            continue
    return rows


def _dir(ws: Workspace) -> Path:
    path = ws.root / _DIR
    path.mkdir(parents=True, exist_ok=True)
    return path


def _repo_of(ws: Workspace) -> Path:
    return ws.root.parent if ws.root.name in {".agentcontrol", "ws"} else ws.root


def _checkpoint_id(name: str | None) -> str:
    raw = (name or "").strip() or iso_now().replace(":", "").replace("-", "")[:15]
    if raw.startswith("checkpoint:"):
        raw = raw.split(":", 1)[1]
    return f"checkpoint:{slugify(raw)}"


def _git_snapshot(repo: Path, cid: str, dest: Path) -> dict[str, Any]:
    if not (repo / ".git").exists() and not (repo / ".git").is_file():
        return {"ok": False, "reason": "not_a_git_repo"}
    ident = cid.split(":", 1)[-1]
    branch = f"agentcontrol/checkpoint/{ident}"
    env = _git_env()
    head = _run(["git", "-C", str(repo), "rev-parse", "HEAD"], env=env)
    if head.returncode != 0:
        return {"ok": False, "reason": (head.stderr or head.stdout or "no_head").strip()}
    sha = (head.stdout or "").strip()
    _run(["git", "-C", str(repo), "branch", "-f", branch, sha], env=env)
    diff = _run(["git", "-C", str(repo), "diff", "HEAD"], env=env)
    patch_text = diff.stdout or ""
    (dest / "workspace.patch").write_text(patch_text, encoding="utf-8")
    _copy_untracked(repo, dest / "untracked", env=env)
    return {
        "ok": True,
        "head": sha,
        "branch": branch,
        "patch": "workspace.patch" if patch_text.strip() else None,
    }


def _git_restore(repo: Path, dest: Path, git: dict[str, Any]) -> None:
    if not git.get("ok"):
        return
    env = _git_env()
    sha = git.get("head")
    if sha:
        _run(["git", "-C", str(repo), "checkout", str(sha), "--", "."], env=env)
    patch = dest / "workspace.patch"
    if patch.is_file() and patch.read_text(encoding="utf-8").strip():
        _run(["git", "-C", str(repo), "apply", "--whitespace=nowarn", str(patch)], env=env)
    untracked = dest / "untracked"
    if untracked.is_dir():
        for src in untracked.rglob("*"):
            if not src.is_file() or _skip_path(str(src.relative_to(untracked))):
                continue
            target = repo / src.relative_to(untracked)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(src.read_bytes())


def _copy_untracked(repo: Path, dest: Path, *, env: dict[str, str]) -> None:
    listed = _run(
        ["git", "-C", str(repo), "ls-files", "--others", "--exclude-standard"],
        env=env,
    )
    if listed.returncode != 0:
        return
    dest.mkdir(parents=True, exist_ok=True)
    for rel in (listed.stdout or "").splitlines():
        text = rel.strip()
        if not text or _skip_path(text):
            continue
        src = repo / text
        if not src.is_file():
            continue
        target = dest / text
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(src.read_bytes())


def _skip_path(rel: str) -> bool:
    parts = Path(rel).parts
    if not parts:
        return True
    if parts[0] in {".agentcontrol", "ws", "checkpoints"}:
        return True
    if any(part in _SKIP_NAMES for part in parts):
        return True
    if rel.startswith(".agentcontrol/"):
        return True
    return Path(rel).suffix in {".sqlite", ".ttl"}


def _restore_task(ws: Workspace, path: Path) -> None:
    if not path.is_file():
        return
    row = json.loads(path.read_text(encoding="utf-8"))
    if not row or not row.get("id"):
        return
    ws.records.upsert_task_contract(
        str(row["id"]),
        str(row.get("body") or ""),
        version=int(row.get("version") or 1),
        status=str(row.get("status") or "active"),
        occurrence=row.get("occurrence"),
        assigned_agent=row.get("assigned_agent"),
        fingerprint=row.get("fingerprint"),
        claimed=bool(row.get("claimed")),
    )


def _restore_findings(ws: Workspace, path: Path) -> None:
    if not path.is_file():
        return
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list):
        return
    for row in rows:
        if not isinstance(row, dict) or not row.get("id"):
            continue
        ws.records.upsert_finding(row, emit_event=False)


def _emit(
    ws: Workspace,
    event_type: str,
    payload: dict[str, Any],
    *,
    actor: str | None,
    session: str | None,
) -> None:
    ws.records.append_session_event(
        event_type,
        session=session,
        occurrence=session,
        actor=actor,
        target=payload.get("id"),
        payload=payload,
    )


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("GIT_AUTHOR_NAME", "agentctl")
    env.setdefault("GIT_AUTHOR_EMAIL", "agentctl@local")
    env.setdefault("GIT_COMMITTER_NAME", "agentctl")
    env.setdefault("GIT_COMMITTER_EMAIL", "agentctl@local")
    return env


def _run(argv: list[str], *, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, env=env, check=False)
