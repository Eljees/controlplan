from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

import yaml

ENVIRONMENTS = ("development", "staging", "production")
ENVIRONMENT_LABELS = {
    "development": ["authority-expansion"],
    "staging": ["authority-expansion", "needs-review"],
    "production": ["authority-expansion", "needs-security-review"],
}
APPROVAL_LABEL = "authority-expansion-approved"


class AuthorityExpansionError(RuntimeError):
    """Capability added to an Agent Contract without review."""


def _capabilities(doc: dict[str, Any]) -> set[str]:
    caps = doc.get("capabilities") or doc.get("spec", {}).get("capabilities") or []
    names: set[str] = set()
    for cap in caps:
        if isinstance(cap, str):
            names.add(cap)
        elif isinstance(cap, dict):
            names.add(str(cap.get("id") or cap.get("name") or cap))
    return names


def _agent_name(doc: dict[str, Any]) -> str:
    return str(
        doc.get("id")
        or doc.get("label")
        or (doc.get("metadata") or {}).get("id")
        or "unknown"
    )


def diff_contracts(base_text: str, head_text: str) -> tuple[str, list[str]]:
    base = yaml.safe_load(base_text) or {}
    head = yaml.safe_load(head_text) or {}
    added = sorted(_capabilities(head) - _capabilities(base))
    return _agent_name(head), added


def format_authority_plan(
    agent: str,
    added: list[str],
    *,
    environment: str = "production",
    environments: Iterable[str] | None = None,
) -> str:
    expansion = "\n".join(added)
    matrix = ", ".join(environments or ENVIRONMENTS)
    labels = ENVIRONMENT_LABELS.get(environment, ENVIRONMENT_LABELS["production"])
    approval = "required" if environment == "production" else "optional"
    return (
        "AGENT CONTROL PLAN\n"
        "HIGH RISK\n"
        "\n"
        "Agent:\n"
        f"{agent}\n"
        "\n"
        "Authority expansion:\n"
        f"{expansion}\n"
        "\n"
        "Environment:\n"
        f"{environment}\n"
        "\n"
        "Environment matrix:\n"
        f"{matrix}\n"
        "\n"
        "Labels:\n"
        + "\n".join(labels)
        + "\n"
        "\n"
        "Approval:\n"
        f"{approval} ({APPROVAL_LABEL} or GitHub environment reviewers)\n"
        "\n"
        "Review required.\n"
    )


def check_authority_plan(
    base_path: Path,
    head_path: Path,
    *,
    environment: str = "production",
    approved: bool = False,
    approved_labels: Iterable[str] = (),
) -> list[str]:
    agent, added = diff_contracts(
        base_path.read_text(encoding="utf-8") if base_path.exists() else "",
        head_path.read_text(encoding="utf-8"),
    )
    if not added:
        return added
    reviewed = approved or APPROVAL_LABEL in set(approved_labels)
    if reviewed:
        return added
    raise AuthorityExpansionError(
        format_authority_plan(agent, added, environment=environment)
    )
