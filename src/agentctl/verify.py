from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable
import json

import yaml

from agentctl.task_lifecycle import FILE_STATUSES, TaskLifecycleError

CRITICAL = {
    "existing sessions revoked",
    "session revocation",
    "tenant isolation",
    "token single-use",
}


def load_task_contract(path: str | Path) -> dict[str, Any]:
    return load_task_contract_from_text(Path(path).read_text(encoding="utf-8"))


def load_task_contract_from_text(text: str) -> dict[str, Any]:
    doc = yaml.safe_load(text) or {}
    spec = doc.get("spec") or doc
    metadata = doc.get("metadata") or {}
    declared = spec.get("status") or metadata.get("status")
    if declared is not None and str(declared) not in FILE_STATUSES:
        raise TaskLifecycleError(
            f"file status {declared!r} is not allowed; YAML may declare {sorted(FILE_STATUSES)}"
        )
    assigned = spec.get("assigned_to") or spec.get("assigned_agent")
    return {
        "id": metadata.get("id") or doc.get("id") or "",
        "required": list(spec.get("required") or []),
        "optional": list(spec.get("optional") or []),
        "forbidden": list(spec.get("forbidden") or []),
        "required_evidence": list(spec.get("required_evidence") or []),
        "objective": spec.get("objective") or metadata.get("objective") or "",
        "assigned_agent": _assigned_agent(assigned),
        "occurrence": spec.get("occurrence") or metadata.get("occurrence"),
        "version": int(spec.get("version") or metadata.get("version") or 1),
        "status": str(declared or "active"),
        "baseline": spec.get("baseline"),
        "constraints": dict(spec.get("constraints") or {}),
        # Optional: requirement → pytest node id(s) for the test-suite collector.
        "tests": dict(spec.get("tests") or {}),
        "raw": doc,
    }


def _assigned_agent(raw: Any) -> str | None:
    if isinstance(raw, dict):
        name = raw.get("agent") or raw.get("id")
    else:
        name = raw
    if not name:
        return None
    text = str(name)
    return text if text.startswith("agent:") else f"agent:{text}"


def verify_task(
    required: Iterable[str],
    evidence: dict[str, bool | None],
    forbidden: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Independent outcome. Agent self-report is not an input."""
    required_list = list(required)
    forbidden_list = list(forbidden or [])
    failed: list[str] = []
    unknown: list[str] = []
    verified = 0
    for item in required_list:
        value = evidence.get(item)
        if value is True:
            verified += 1
        elif value is False:
            failed.append(item)
        else:
            unknown.append(item)
    for item in forbidden_list:
        if evidence.get(item) is True:
            failed.append(f"forbidden:{item}")
    if not required_list and not failed:
        result = "UNKNOWN"
    elif any(item.startswith("forbidden:") for item in failed):
        result = "FAIL"
    elif failed:
        critical_hit = any(_is_critical(item) for item in failed)
        result = "FAIL" if critical_hit or verified == 0 else "PARTIAL"
    elif unknown:
        result = "PARTIAL" if verified else "UNKNOWN"
    else:
        result = "PASS"
    return {
        "result": result,
        "verified": verified,
        "required": len(required_list),
        "failed": failed,
        "unknown": unknown,
    }


def verify_contract_file(contract_path: str | Path, evidence_path: str | Path) -> dict[str, Any]:
    contract = load_task_contract(contract_path)
    evidence_raw = json.loads(Path(evidence_path).read_text(encoding="utf-8"))
    evidence = {str(key): value for key, value in evidence_raw.items()}
    outcome = verify_task(
        contract["required"],
        evidence,
        forbidden=contract["forbidden"],
    )
    outcome["task"] = contract["id"]
    return outcome


def _is_critical(item: str) -> bool:
    lowered = item.lower()
    return any(marker in lowered for marker in CRITICAL)
