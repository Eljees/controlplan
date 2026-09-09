from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from control_kernel.workspace import Workspace


def load_application_contract(path: str | Path) -> dict[str, Any]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


def reconcile_agent_contract(workspace: Workspace, contract_path: str | Path) -> dict[str, Any]:
    """Declared Agent Contract vs live grants. Conversation does not amend grants."""
    doc = yaml.safe_load(Path(contract_path).read_text(encoding="utf-8")) or {}
    declared: set[str] = set()
    for cap in doc.get("capabilities") or []:
        if isinstance(cap, str):
            declared.add(cap)
        elif isinstance(cap, dict):
            declared.add(str(cap.get("id") or cap.get("name")))
    live: set[str] = set()
    for grant in workspace.grants():
        for cap_id in workspace.entities.granted_capabilities(grant.id):
            live.add(cap_id)
    extra = sorted(live - declared)
    missing = sorted(declared - live)
    return {
        "agent": doc.get("id"),
        "declared": sorted(declared),
        "live": sorted(live),
        "extra_live": extra,
        "missing_live": missing,
        "drift": bool(extra or missing),
    }
