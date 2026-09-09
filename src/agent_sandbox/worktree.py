"""Isolated git worktree for S1. Lightweight mode: shared object store.

Stronger clone-and-export is S2. Test what shared .git operations remain possible.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from control_kernel.ids import slugify


class WorktreeError(RuntimeError):
    """Could not create or remove a sandbox worktree."""


def worktree_path(repo: Path, task: str) -> Path:
    slug = slugify(task.replace("task:", "").replace("sandbox:", "") or "task")
    return Path(repo).resolve() / ".agentcontrol" / "worktrees" / slug


def create_worktree(repo: Path, task: str, *, branch: str | None = None) -> dict[str, Any]:
    root = Path(repo).resolve()
    dest = worktree_path(root, task)
    slug = dest.name
    branch_name = branch or f"sandbox/{slug}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        return {
            "path": str(dest),
            "branch": branch_name,
            "created": False,
            "mode": "worktree",
        }
    completed = subprocess.run(
        ["git", "-C", str(root), "worktree", "add", "-B", branch_name, str(dest)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise WorktreeError((completed.stderr or completed.stdout or "worktree add failed").strip())
    return {
        "path": str(dest),
        "branch": branch_name,
        "created": True,
        "mode": "worktree",
        "shared_git": True,
        "note": "Lightweight mode shares .git with the primary checkout. Hardened clone mode is S2.",
    }


def remove_worktree(repo: Path, task: str) -> None:
    dest = worktree_path(repo, task)
    if not dest.exists():
        return
    subprocess.run(
        ["git", "-C", str(Path(repo).resolve()), "worktree", "remove", "--force", str(dest)],
        capture_output=True,
        text=True,
        check=False,
    )
    if dest.exists():
        raise WorktreeError(f"worktree still present: {dest}")
