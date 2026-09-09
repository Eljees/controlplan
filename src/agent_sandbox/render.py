"""Human-readable sandbox plan. Authority stays in agentd."""

from __future__ import annotations

from typing import Any

from agent_sandbox.contract import CompiledSandbox
from agent_sandbox.coverage import render_coverage


def render_plan(compiled: CompiledSandbox, plan: dict[str, Any], *, task: str | None = None) -> str:
    network = "DENIED" if compiled.network == "deny" else "UNRESTRICTED (labeled)"
    lines = [
        f"SANDBOX {plan.get('instance_id') or compiled.profile}",
        f"Level                 {compiled.level}",
        f"Backend               {plan.get('backend')}",
        f"Task                  {task or '—'}",
        f"Workspace             {compiled.workspace}",
        f"                      → {compiled.workspace_inside} RW",
        f"Host home             {compiled.host_home.upper()}",
        f"Network               {network}",
        f"Processes             {'ISOLATED' if compiled.processes_isolated else 'HOST'}",
        "/tmp                  PRIVATE",
        f"Secrets               {'NONE' if not compiled.secrets else ', '.join(compiled.secrets)}",
        f"CPU                   {compiled.cpu}{' (advisory)' if not compiled.resources_enforced else ''}",
        f"Memory                {compiled.memory}{' (advisory)' if not compiled.resources_enforced else ''}",
        f"Git                   {compiled.git_mode} (shared objects in lightweight mode)",
        "",
        "Authority stays in agentd. This layer only constrains physical effects.",
        "Effective action = ALLOW from authorize() AND permitted by this sandbox.",
        "",
        render_coverage(),
    ]
    if compiled.network == "allow":
        lines.append("Network is ON for this sandbox — not domain-restricted. Label it.")
    return "\n".join(lines)
