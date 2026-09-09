"""Beta onboarding: default seed, adapter smoke, workspace summary."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agentctl.install import DEFAULT_AGENTD, DEFAULT_ACTOR
from agentd.client import health_remote, intercept_remote
from control_kernel.credential import CredentialError, load_token, persist_token, verify
from control_kernel.ids import Kind, make_id
from control_kernel.workspace import Workspace

S1_SENTENCE = (
    "S1 isolates CLI agents and commands launched inside its workspace. "
    "It does not sandbox arbitrary GUI editor processes operating on the host checkout."
)


def seed_default(ws: Workspace) -> dict[str, str]:
    """Owner + coder + read/write files. Idempotent. No billing (that is --demo)."""
    store = ws.entities
    created = False
    owner_id = make_id(Kind.USER, "owner")
    if store.get(owner_id) is None:
        owner_id = store.register_user("owner")
        created = True
    coder_id = make_id(Kind.AGENT, "coder")
    if store.get(coder_id) is None:
        coder_id = store.register_agent("coder", serves=owner_id)
        created = True
    files = store.register_capability("files", tools=["read_file", "write_file"])
    open_grant = False
    for auth in store.by_kind(Kind.AUTHORIZATION):
        if auth.properties.get("principal") != coder_id:
            continue
        if files in store.granted_capabilities(auth.id):
            if store.authorization_status(auth) not in {"revoked", "denied", "expired", "superseded"}:
                open_grant = True
                break
    if not open_grant:
        store.grant(principal=coder_id, capability_id=files, grantor=owner_id)
        created = True
    return {
        "owner": owner_id,
        "agent": coder_id,
        "capability": files,
        "action": "created" if created else "unchanged",
    }


def issue_if_needed(ws: Workspace, actor: str, *, ttl: str = "8h") -> tuple[Path | None, str]:
    from control_kernel.credential import issue, parse_ttl

    tokens = list((ws.root / "credentials").glob("*")) if (ws.root / "credentials").exists() else []
    for path in tokens:
        if path.name.startswith(".") or path.name == "replay.json" or not path.is_file():
            continue
        try:
            token = load_token(path)
            claims = verify(ws.trust, token, replay=ws.replay)
            if claims.get("agent_id") != actor:
                continue
            return path, "unchanged"
        except (CredentialError, OSError):
            continue
    token = issue(ws.trust, ws.entities, agent_id=actor, ttl_seconds=parse_ttl(ttl), replay=ws.replay)
    return persist_token(ws.root, actor, token), "issued"


def smoke_adapter(
    ws: Workspace,
    *,
    actor: str = DEFAULT_ACTOR,
    agentd_url: str = DEFAULT_AGENTD,
    probe_sidecar: bool = True,
) -> dict[str, Any]:
    allowed = ws.authorize(actor, "read_file", None, "session:smoke")
    denied = ws.authorize(actor, "bash", None, "session:smoke")
    sidecar = health_remote(agentd_url, timeout=1.0) if probe_sidecar else {"ok": False, "reason": "skipped"}
    remote: dict[str, Any] = {}
    if sidecar.get("ok"):
        remote = intercept_remote(
            agentd_url,
            {"adapter": "smoke", "actor": actor, "tool": "read_file", "occurrence": "session:smoke"},
            timeout=2.0,
        )
    ok = allowed.outcome == "allow" and denied.outcome == "deny"
    return {
        "ok": ok,
        "allowed_probe": allowed.outcome,
        "denied_probe": denied.outcome,
        "sidecar": sidecar.get("ok"),
        "sidecar_status": sidecar.get("status") or sidecar.get("reason") or sidecar.get("error"),
        "remote_outcome": remote.get("outcome"),
        "event_recorded": ws.records.decision_count() > 0,
    }


def render_smoke(probe: dict[str, Any], *, adapter: str = "Claude Code") -> str:
    lines = [
        f"Testing {adapter} integration...",
        f"{'✓' if probe.get('sidecar') else '○'} sidecar reachable",
        f"{'✓' if probe.get('allowed_probe') == 'allow' else '✕'} allowed probe → {str(probe.get('allowed_probe') or 'n/a').upper()}",
        f"{'✓' if probe.get('denied_probe') == 'deny' else '✕'} denied probe → {str(probe.get('denied_probe') or 'n/a').upper()}",
        f"{'✓' if probe.get('event_recorded') else '○'} event recorded",
    ]
    if probe.get("ok"):
        lines.append(f"{adapter} integration: READY")
    else:
        lines.append(f"{adapter} integration: NOT READY")
    return "\n".join(lines)


def workspace_summary(
    ws: Workspace,
    *,
    agentd_url: str = DEFAULT_AGENTD,
    adapters: dict[str, str] | None = None,
    sandbox_enabled: bool = False,
) -> dict[str, Any]:
    from agentd.client import policy_remote

    desired = ws.sync_policy()
    runtime = policy_remote(agentd_url, timeout=1.0)
    sidecar = "RUNNING" if runtime.get("ok") else "DOWN"
    policy = runtime.get("status") or ("UNREACHABLE" if not runtime.get("ok") else "UNKNOWN")
    policy_ok = sidecar == "RUNNING" and str(policy).upper() not in {
        "STALE",
        "UNREACHABLE",
        "FOREIGN",
        "UNKNOWN",
        "",
    }
    creds = ws.root / "credentials"
    token_ok = creds.exists() and any(
        path.is_file() and path.name not in {"replay.json"} for path in creds.iterdir()
    )
    return {
        "workspace": str(Path.cwd()),
        "root": str(ws.root),
        "control_plane": "READY" if policy_ok else "NOT READY",
        "agentd": sidecar,
        "adapters": adapters or {},
        "identity": "SIGNED_RUNTIME" if token_ok else "LOCAL_TRUSTED",
        "sandbox": "ENABLED" if sandbox_enabled else "NOT ENABLED",
        "policy": policy,
        "desired_policy_version": desired.get("desired_policy_version"),
        "protection": {
            "tool_authority": True,
            "task_provenance": True,
            "post_action_events": True,
            "task_verification": True,
            "process_isolation": sandbox_enabled,
        },
        "s1": S1_SENTENCE,
    }


def render_summary(row: dict[str, Any]) -> str:
    adapters = row.get("adapters") or {}
    adapter_lines = (
        [f"  {name:<16} {state}" for name, state in adapters.items()]
        or ["  (none installed)"]
    )
    prot = row.get("protection") or {}
    return "\n".join(
        [
            "AGENT CONTROL",
            f"Workspace",
            str(row.get("workspace") or "-"),
            "Control plane",
            str(row.get("control_plane") or "-"),
            "Agentd",
            str(row.get("agentd") or "-"),
            "Adapters",
            *adapter_lines,
            "Identity",
            str(row.get("identity") or "-"),
            "Sandbox",
            str(row.get("sandbox") or "-"),
            "Policy",
            str(row.get("policy") or "-"),
            "Protection",
            f"  Tool authority        {'✓' if prot.get('tool_authority') else '○'}",
            f"  Task provenance       {'✓' if prot.get('task_provenance') else '○'}",
            f"  Post-action events    {'✓' if prot.get('post_action_events') else '○'}",
            f"  Task verification     {'✓' if prot.get('task_verification') else '○'}",
            f"  Process isolation     {'✓' if prot.get('process_isolation') else '○'}",
            "",
            S1_SENTENCE,
        ]
    )


QUICKSTART_STORY = """Want to see why Agent Control exists?

YOU
Implement user suspension.

CLAUDE
Done.

CONTROL PLAN
CLAIM                 COMPLETE
VERIFIED              4 / 6
✕ Existing session still works
✕ Existing API token still works
Evidence              auth/session.py
Introduced by         Claude Code
Recommendation        DO NOT MERGE

Then:
  agentctl task remaining
Claude fixes it.
Then:
  6 / 6
  MERGE

This is the seed fixture story (Gold Corpus SU-02). Run:
  agentctl corpus score --id SU-02
"""
