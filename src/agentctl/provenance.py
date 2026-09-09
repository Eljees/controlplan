from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from control_kernel.records import RecordStore

CHAIN = ("agent", "task", "tool", "file", "commit", "requirement", "finding")


def record_event(path: Path, event: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, sort_keys=True) + "\n")


def load_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rows.append(json.loads(line))
    return rows


def chain_for(path: Path, occurrence: str) -> list[dict[str, Any]]:
    return [row for row in load_events(path) if row.get("occurrence") == occurrence]


def lineage(
    path: Path,
    occurrence: str,
    records: RecordStore | None = None,
) -> dict[str, Any]:
    """Agent → Task → Tool → File → Commit → Requirement → Finding."""
    events = chain_for(path, occurrence)
    linked: dict[str, Any] = {key: None for key in CHAIN}
    linked["occurrence"] = occurrence
    linked["events"] = events
    for event in events:
        for key in CHAIN:
            if event.get(key) and linked[key] is None:
                linked[key] = event[key]
    if records is not None:
        stored = records.lineage_for(occurrence)
        for key in CHAIN:
            if linked[key] is None and stored.get(key):
                linked[key] = stored[key]
        linked["durable"] = stored
    return linked


def introduced_by(records: RecordStore, finding_id: str) -> dict[str, Any]:
    """Which agent/task/occurrence produced this finding."""
    occs = records.occurrences_for_finding(finding_id)
    empty = {
        "finding": finding_id,
        "agent": None,
        "task": None,
        "tool": None,
        "file": None,
        "commit": None,
        "occurrence": None,
    }
    if not occs:
        found = records.get_finding(finding_id)
        empty["expected"] = None if found is None else found.get("expected")
        empty["observed"] = None if found is None else found.get("observed")
        return empty
    stored = records.lineage_for(occs[0])
    found = records.get_finding(finding_id)
    return {
        "finding": finding_id,
        "agent": stored.get("agent"),
        "task": stored.get("task"),
        "tool": stored.get("tool"),
        "file": stored.get("file"),
        "commit": stored.get("commit"),
        "occurrence": stored.get("parent") or stored.get("occurrence") or occs[0],
        "expected": None if found is None else found.get("expected"),
        "observed": None if found is None else found.get("observed"),
    }
