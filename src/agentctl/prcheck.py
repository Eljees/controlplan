"""PR check from task proof. DO NOT MERGE is the GitHub check conclusion.

Same bundle as `agentctl task proof`. Observer of verify + timeline.
Never part of authorize().
"""

from __future__ import annotations

from typing import Any

from agentctl.proof import build_proof, render_proof
from control_kernel.workspace import Workspace

_MERGE = "MERGE"


def run_pr_check(ws: Workspace, contract: dict[str, Any]) -> dict[str, Any]:
    """GitHub check payload from the independent completion report."""
    bundle = build_proof(ws, contract)
    recommendation = str(bundle.get("recommendation") or "DO NOT MERGE")
    merge = recommendation == _MERGE
    return {
        "task": bundle.get("task"),
        "recommendation": recommendation,
        "verified_result": bundle.get("verified_result"),
        "conclusion": "success" if merge else "failure",
        "title": recommendation,
        "summary": _summary(bundle),
        "comment": _comment(bundle),
        "proof": bundle,
    }


def render_github(result: dict[str, Any]) -> str:
    """Annotations for GitHub Actions logs and $GITHUB_STEP_SUMMARY."""
    title = str(result.get("title") or "DO NOT MERGE")
    summary = str(result.get("summary") or title)
    comment = str(result.get("comment") or "")
    if result.get("conclusion") == "success":
        return f"::notice title={title}::{summary}\n{comment}"
    return f"::error title={title}::{summary}\n{comment}"


def _summary(bundle: dict[str, Any]) -> str:
    req = bundle.get("requirements") or {}
    return (
        f"{bundle.get('recommendation')} — verified {bundle.get('verified_result')} "
        f"({req.get('verified', 0)}/{req.get('required', 0)} requirements)"
    )


def _comment(bundle: dict[str, Any]) -> str:
    rec = str(bundle.get("recommendation") or "DO NOT MERGE")
    body = render_proof(bundle).rstrip()
    return (
        f"## Control Plan — {rec}\n\n"
        "Independent completion report (`agentctl task proof`). "
        "Agent claim is displayed, not trusted.\n\n"
        "```\n"
        f"{body}\n"
        "```\n"
    )
