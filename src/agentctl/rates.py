from __future__ import annotations

from collections import defaultdict
from typing import Any

from control_kernel.records import RecordStore

OUTCOMES = frozenset({"passed", "partial", "failed", "unknown"})


def completion_report(records: RecordStore) -> dict[str, Any]:
    history = records.list_task_outcomes()
    report = rates_from_rows(history)
    report["source"] = "task_outcomes"
    return report


def scoreboard(records: RecordStore) -> dict[str, Any]:
    """Per-agent verified / false-completion / regression rates on this workspace."""
    history = records.list_task_outcomes()
    by_agent: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in history:
        by_agent[str(row.get("actor") or "unknown")].append(row)
    agents = []
    for actor, rows in sorted(by_agent.items()):
        item = rates_from_rows(rows)
        item["agent"] = actor
        agents.append(item)
    return {
        "agents": agents,
        "overall": rates_from_rows(history),
        "source": "task_outcomes",
    }


def rates_from_rows(history: list[dict[str, Any]]) -> dict[str, Any]:
    latest: dict[str, dict[str, Any]] = {}
    by_task: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in history:
        latest[row["task_id"]] = row
        by_task[row["task_id"]].append(row)
    verified = [row for row in latest.values() if row["status"] in OUTCOMES]
    passed = [row for row in verified if row["status"] == "passed"]
    claimed = [row for row in latest.values() if row["claimed"]]
    false_complete = [row for row in claimed if row["status"] != "passed"]
    regressed: list[str] = []
    ever_passed = 0
    for task_id, rows in by_task.items():
        saw_pass = False
        fell = False
        for row in rows:
            if row["status"] == "passed":
                saw_pass = True
            elif saw_pass and row["status"] in {"failed", "partial"}:
                fell = True
        if saw_pass:
            ever_passed += 1
        if fell:
            regressed.append(task_id)
    return {
        "tasks": len(latest),
        "passed": len(passed),
        "claimed": len(claimed),
        "regressed": sorted(regressed),
        "verified_completion_rate": _rate(len(passed), len(verified)),
        "false_completion_rate": _rate(len(false_complete), len(claimed)),
        "regression_rate": _rate(len(regressed), ever_passed),
    }


def _rate(num: int, den: int) -> float:
    if den <= 0:
        return 0.0
    return round(num / den, 4)
