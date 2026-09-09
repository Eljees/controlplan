from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from hashlib import sha256
import json
import os

from control_kernel.time import iso_now

GATE_INSTALLS = 100
GATE_REPOS = 25
GATE_RETAINED = 10
RETAIN_DAYS = 30
WEEK_DAYS = 7
# Qualitative (interview / support), not stored in wagr.json:
GATE_CARED_ABOUT_FINDINGS = 5
GATE_SECOND_REPO_USERS = 3


def wagr_path(root: str | Path) -> Path:
    return Path(root) / "wagr.json"


def load_wagr(root: str | Path) -> dict[str, Any]:
    path = wagr_path(root)
    if not path.exists():
        return {"installs": [], "repos": {}}
    return json.loads(path.read_text(encoding="utf-8"))


def save_wagr(root: str | Path, doc: dict[str, Any]) -> None:
    path = wagr_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def record_install(root: str | Path, *, at: str | None = None, kind: str = "agentctl") -> dict[str, Any]:
    doc = load_wagr(root)
    stamp = at or iso_now()
    doc.setdefault("installs", []).append({"at": stamp, "kind": kind})
    save_wagr(root, doc)
    return doc


def record_repo(
    root: str | Path,
    repo_id: str,
    *,
    at: str | None = None,
) -> dict[str, Any]:
    doc = load_wagr(root)
    stamp = at or iso_now()
    repos = doc.setdefault("repos", {})
    row = repos.get(repo_id) or {"first_seen": stamp, "last_seen": stamp}
    row["last_seen"] = stamp
    row.setdefault("first_seen", stamp)
    repos[repo_id] = row
    save_wagr(root, doc)
    return doc


def report(
    root: str | Path,
    *,
    now: str | None = None,
    retain_days: int = RETAIN_DAYS,
) -> dict[str, Any]:
    doc = load_wagr(root)
    clock = _parse(now or iso_now()) or datetime.now(timezone.utc)
    installs = len(doc.get("installs") or [])
    repos = doc.get("repos") or {}
    weekly = 0
    retained = 0
    for row in repos.values():
        last = _parse(row.get("last_seen") or "")
        first = _parse(row.get("first_seen") or "")
        if last is not None and clock - last <= timedelta(days=WEEK_DAYS):
            weekly += 1
        if first is not None and last is not None and last - first >= timedelta(days=retain_days):
            retained += 1
    missing: list[str] = []
    if installs < GATE_INSTALLS:
        missing.append(f"installs {installs}/{GATE_INSTALLS}")
    if len(repos) < GATE_REPOS:
        missing.append(f"repos {len(repos)}/{GATE_REPOS}")
    if retained < GATE_RETAINED:
        missing.append(f"retained {retained}/{GATE_RETAINED}")
    return {
        "metric": "WAGR",
        "weekly_active_governed_repositories": weekly,
        "installs": installs,
        "repos": len(repos),
        "retained": retained,
        "gate": {
            "installs": GATE_INSTALLS,
            "repos": GATE_REPOS,
            "retained": GATE_RETAINED,
            "retain_days": retain_days,
            "cared_about_findings": GATE_CARED_ABOUT_FINDINGS,
            "second_repo_users": GATE_SECOND_REPO_USERS,
            "qualitative": True,
        },
        "met": not missing,
        "missing": missing,
        "network": False,
    }


def _partner_salt(root: str | Path) -> str:
    path = Path(root) / "wagr-export-salt"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    secret = sha256(os.urandom(32)).hexdigest()
    path.write_text(secret + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return secret


def hash_repo_id(repo_id: str, salt: str) -> str:
    return sha256(f"{salt}:{repo_id}".encode("utf-8")).hexdigest()[:16]


def export_partner(root: str | Path, *, now: str | None = None) -> dict[str, Any]:
    """Redacted WAGR bundle for a named design partner. No paths, grants, or findings."""
    payload = report(root, now=now)
    doc = load_wagr(root)
    salt = _partner_salt(root)
    repos = []
    for repo_id, row in (doc.get("repos") or {}).items():
        repos.append(
            {
                "repo_hash": hash_repo_id(str(repo_id), salt),
                "first_seen_bucket": str(row.get("first_seen") or "")[:10],
                "last_seen_bucket": str(row.get("last_seen") or "")[:10],
            }
        )
    return {
        "kind": "agentcontrol.wagr.partner",
        "version": "0.1.0",
        "generated_at": (now or iso_now())[:10],
        "installs": payload["installs"],
        "repos": payload["repos"],
        "retained": payload["retained"],
        "weekly_active_governed_repositories": payload["weekly_active_governed_repositories"],
        "gate": payload["gate"],
        "met": payload["met"],
        "missing": payload["missing"],
        "repo_hashes": repos,
        "never": [
            "source code",
            "paths",
            "prompts",
            "TaskContracts",
            "findings",
            "credentials",
            "authorization graph",
        ],
        "network": False,
    }


def _parse(stamp: str) -> datetime | None:
    if not stamp:
        return None
    text = stamp.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed
