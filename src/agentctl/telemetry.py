"""Opt-in product telemetry. Default OFF. Never ships source, paths, or grants."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

from control_kernel.time import iso_now

ALLOWED_EVENTS = (
    "installation_id",
    "event",
    "repo_hash",
    "date_bucket",
    "version",
)

FORBIDDEN = (
    "source code",
    "paths",
    "prompts",
    "TaskContracts",
    "agent conversations",
    "findings",
    "credentials",
    "authorization graph",
)


def telemetry_path(root: str | Path) -> Path:
    return Path(root) / "telemetry.json"


def load_state(root: str | Path) -> dict[str, Any]:
    path = telemetry_path(root)
    if not path.exists():
        return {"enabled": False, "installation_id": None, "endpoint": None, "events": []}
    return json.loads(path.read_text(encoding="utf-8"))


def save_state(root: str | Path, doc: dict[str, Any]) -> dict[str, Any]:
    path = telemetry_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def status(root: str | Path) -> dict[str, Any]:
    doc = load_state(root)
    enabled = bool(doc.get("enabled"))
    return {
        "enabled": enabled,
        "state": "ON" if enabled else "OFF",
        "installation_id": doc.get("installation_id"),
        "endpoint": doc.get("endpoint"),
        "network": bool(doc.get("endpoint")),
        "allowed_fields": list(ALLOWED_EVENTS),
        "never_sends": list(FORBIDDEN),
        "note": (
            "Public OSS stays local. Enable only records a random installation_id. "
            "No events leave the machine unless AGENTCTL_TELEMETRY_ENDPOINT is set."
        ),
    }


def enable(root: str | Path, *, endpoint: str | None = None) -> dict[str, Any]:
    doc = load_state(root)
    doc["enabled"] = True
    doc["installation_id"] = doc.get("installation_id") or str(uuid4())
    doc["enabled_at"] = iso_now()
    if endpoint:
        doc["endpoint"] = endpoint
    save_state(root, doc)
    return status(root)


def disable(root: str | Path) -> dict[str, Any]:
    doc = load_state(root)
    doc["enabled"] = False
    doc["disabled_at"] = iso_now()
    save_state(root, doc)
    return status(root)


def record_event(
    root: str | Path,
    event: str,
    *,
    repo_hash: str | None = None,
    version: str = "0.1.0",
) -> dict[str, Any] | None:
    """Append an anonymous aggregate. Never includes paths or findings."""
    doc = load_state(root)
    if not doc.get("enabled"):
        return None
    row = {
        "installation_id": doc.get("installation_id"),
        "event": event,
        "repo_hash": repo_hash,
        "date_bucket": iso_now()[:10],
        "version": version,
    }
    extra = {key: value for key, value in row.items() if key not in ALLOWED_EVENTS}
    if extra:
        raise ValueError(f"telemetry forbids extra fields: {sorted(extra)}")
    doc.setdefault("events", []).append(row)
    save_state(root, doc)
    return row
