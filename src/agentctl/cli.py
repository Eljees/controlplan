from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import yaml

from agentctl.appgraph import extract_application_graph, reconcile_application_contract
from agentctl.audit import audit_tree, render_findings
from agentctl.auth_state import auth_state_findings, extract_auth_states
from agentctl.collect import collect_from_app, load_app
from agentctl.adapter_scaffold import ScaffoldError, scaffold as scaffold_adapter
from agentctl.conformance import render_matrix, run_conformance, write_conformance
from agentctl.corpus import CorpusError, corpus_root, render_score, run_corpus, write_reports
from agentctl.corpus_baseline import (
    DEFAULT_BASELINE_DIR,
    compare_baseline,
    load_baseline,
    render_compare,
    reproducibility_header,
    write_baseline,
)
from agentctl.decisions import record_decision, render_list
from agentctl.debug import format_task_debug, probable_divergence
from agentctl.daemon import install as install_daemon, logs as daemon_logs, start as start_daemon, status as daemon_status, stop as stop_daemon, uninstall as uninstall_daemon
from agentctl.doctor import repair_doctor, run_doctor
from agentctl.explain import explain_file, explain_requirement, render_file, render_requirement
from agentctl.github_ci import AuthorityExpansionError, check_authority_plan
from agentctl.http_probe import collect_from_http
from agentctl.incremental import plan_incremental
from agentctl.checkpoint import CheckpointError, list_checkpoints, restore_checkpoint, save_checkpoint
from agentctl.handoff import build_handoff, render_handoff
from agentctl.hunk import annotate_path, render_hunk
from agentctl.install import (
    DEFAULT_ACTOR,
    DEFAULT_AGENTD,
    classify_write,
    combine_actions,
    detect_adapters,
    install_claude_hook,
    install_cline_mcp,
    install_cursor_hooks,
    install_ide_panel,
    install_mcp_stdio,
    install_roo_mcp,
    install_vscode_mcp,
    uninstall_claude_hook,
    uninstall_cursor_hooks,
    uninstall_ide_panel,
    uninstall_mcp_stdio,
)
from agentctl.onboard import (
    QUICKSTART_STORY,
    S1_SENTENCE,
    issue_if_needed,
    render_smoke,
    render_summary,
    seed_default,
    smoke_adapter,
    workspace_summary,
)
from agentctl.prcheck import render_github, run_pr_check
from agentctl.provenance import introduced_by, lineage, load_events
from agentctl.proof import build_proof, render_proof, render_send_back
from agentctl.review import build_review, render_review
from agentctl.reconcile import load_application_contract, reconcile_agent_contract
from agentctl.routes import extract_routes
from agentctl.test_evidence import collect_from_tests
from agentctl.rates import completion_report, scoreboard
from agentctl.release import render_release_check, run_release_check, write_status
from agentctl.status_sync import sync_status_artifacts
from agentctl.telemetry import record_event
from agentctl.task_lifecycle import (
    TaskLifecycleError,
    activate,
    apply_verify,
    claim_complete,
    sync_contract,
)
from agentctl.verify import CRITICAL, load_task_contract, verify_contract_file, verify_task
from agentctl.wagr import export_partner, record_install, record_repo, report as wagr_report
from agentctl.watch import run_watch
from agentctl.workflow import list_packs, run_auth_lifecycle, run_workflow
from agentd.client import policy_remote, sync_remote
from control_kernel.constraints import ConstraintError, merge_constraint_flags, parse_arg_flags
from control_kernel.credential import (
    CredentialError,
    attenuate,
    issue,
    parse_ttl,
    persist_token,
    split_token,
    verify,
)
from control_kernel.entities import (
    CapabilityExistsError,
    CapabilityExpansionError,
    GrantLifecycleError,
    PrincipalExistsError,
    UnrestrictedShellError,
)
from control_kernel.ids import Kind, make_id
from control_kernel.ontology import validate_compiled
from control_kernel.trust import TrustIntegrityError
from control_kernel.workspace import Workspace

DEFAULT_ROOT = Path(".agentcontrol")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentctl",
        description="Local control plane for agentic software. No cloud account.",
    )
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser(
        "init",
        help="Create .agentcontrol. --demo adds owner, coder (files), and billing (customer.read).",
    )
    init_p.add_argument(
        "--demo",
        action="store_true",
        help="Register user:owner, agent:coder + capability:files, and agent:billing + capability:customer.read.",
    )
    init_p.add_argument(
        "--yes",
        action="store_true",
        help="Non-interactive default seed: owner, coder, read/write files. Start agentd only with --start-daemon.",
    )
    init_p.add_argument(
        "--start-daemon",
        action="store_true",
        help="Install and start the user-level agentd service after init.",
    )

    val_p = sub.add_parser("validate")
    val_p.add_argument("path", type=Path)

    get_p = sub.add_parser("get", help="List users, agents, capabilities (catalog), or grants.")
    get_p.add_argument("what", choices=["users", "agents", "capabilities", "grants"])
    get_p.add_argument("--format", choices=["text", "json"], default="text")

    desc_p = sub.add_parser("describe")
    desc_p.add_argument("entity_id")

    user_p = sub.add_parser(
        "user",
        help="Create a user. Bare --name creates if missing and prints impact.",
    )
    user_p.add_argument(
        "user_cmd",
        nargs="?",
        choices=["create"],
        help="create fails if the name exists. Omit to create-or-leave.",
    )
    user_p.add_argument("--name", required=True, help="Becomes user:<name>.")

    agent_p = sub.add_parser(
        "agent",
        help="Create an agent that serves a user. Bare --name/--serves creates if missing.",
    )
    agent_p.add_argument(
        "agent_cmd",
        nargs="?",
        choices=["create"],
        help="create fails if the name exists. Omit to create-or-leave.",
    )
    agent_p.add_argument("--name", required=True, help="Becomes agent:<name>.")
    agent_p.add_argument(
        "--serves",
        help="User this agent serves (user:owner or owner). Required when the agent does not exist.",
    )

    cap_p = sub.add_parser(
        "capability",
        help="Create, update, or diff a named tool list. Bare --name/--tool applies and always prints impact.",
    )
    cap_p.add_argument(
        "capability_cmd",
        nargs="?",
        choices=["create", "update", "diff"],
        help="create fails if the name exists. update replaces tools. diff does not write.",
    )
    cap_p.add_argument("--name", required=True, help="Becomes capability:<name>.")
    cap_p.add_argument(
        "--tool",
        action="append",
        dest="tools",
        required=True,
        help="Repeatable. Prefer --tool bash:git. Bare --tool bash is risk:critical.",
    )
    cap_p.add_argument(
        "--allow-expansion",
        action="store_true",
        help="Required when create/update/re-register adds tools to a capability that already has live grants.",
    )
    cap_p.add_argument(
        "--allow-unrestricted-shell",
        action="store_true",
        help="Required to create or update a capability that includes unrestricted bash (risk:critical).",
    )

    grant_p = sub.add_parser("grant", help="Grant a capability to an agent.")
    grant_p.add_argument("--principal", required=True)
    grant_p.add_argument("--capability", required=True)
    grant_p.add_argument("--grantor", required=True)
    grant_p.add_argument(
        "--scoped-to",
        action="append",
        default=None,
        help="Repeatable. Exact id, dir/ prefix, glob (src/**), or negation (!.env*).",
    )
    grant_p.add_argument("--must-confirm", action="store_true")
    grant_p.add_argument(
        "--allow-unrestricted-shell",
        action="store_true",
        help="Required to issue an active grant of unrestricted bash (risk:critical). Prefer bash:git.",
    )
    _add_constraint_arg(grant_p)
    _add_lifetime_args(grant_p)

    req_p = sub.add_parser("request", help="Agent asks for a capability. Not live until approve.")
    req_p.add_argument("--principal", required=True)
    req_p.add_argument("--capability", required=True)
    req_p.add_argument("--scoped-to", action="append", default=None)
    req_p.add_argument("--must-confirm", action="store_true")
    _add_constraint_arg(req_p)
    _add_lifetime_args(req_p)

    appr_p = sub.add_parser("approve", help="Owner consents to a pending grant.")
    appr_p.add_argument("authorization_id")
    appr_p.add_argument("--by", required=True)
    _add_constraint_arg(appr_p)
    _add_lifetime_args(appr_p, durable=True)

    deny_p = sub.add_parser("deny", help="Owner refuses a pending grant.")
    deny_p.add_argument("authorization_id")
    deny_p.add_argument("--by", required=True)

    rev_p = sub.add_parser("revoke")
    rev_p.add_argument("authorization_id")
    rev_p.add_argument("--by", required=True)

    end_p = sub.add_parser("end-session", help="Expire session grants for a chat. Durable grants stay.")
    end_p.add_argument("session")
    end_p.add_argument("--by", required=True)

    check_p = sub.add_parser("check")
    _add_auth_args(check_p)

    why_p = sub.add_parser("why")
    _add_auth_args(why_p)

    status_p = sub.add_parser(
        "status",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  controlplan status\n"
            "  controlplan --root ./project/.agentcontrol status\n"
            "  controlplan status --agentd-url http://127.0.0.1:8746"
        ),
    )
    status_p.add_argument("--agentd-url", default=DEFAULT_AGENTD)
    watch_p = sub.add_parser(
        "watch",
        help="Live session view from local records.sqlite. Observer of decisions, not authorize().",
    )
    watch_p.add_argument("--session", help="session:<id> or a raw chat id.")
    watch_p.add_argument("--task", help="task:<id>. Pins the session from that TaskContract occurrence.")
    watch_p.add_argument("--why", action="store_true", help="Show deny/confirm reasons.")
    watch_p.add_argument(
        "--changes",
        action="store_true",
        help="Only artifact.changed events, with REQ/workflow/risk, DEC-* CONFLICT, and TASK DRIFT.",
    )
    watch_p.add_argument("--findings", action="store_true", help="Only finding events.")
    watch_p.add_argument("--follow", action="store_true", help="Poll sqlite for new events.")
    watch_p.add_argument("--format", dest="fmt", default="text", choices=["text", "json"])
    watch_p.add_argument("--limit", type=int, default=20)
    sync_p = sub.add_parser(
        "sync",
        help="Reload sidecar from desired policy-state. Prints CURRENT or STALE.",
    )
    sync_p.add_argument("--agentd-url", default=DEFAULT_AGENTD)
    doctor_p = sub.add_parser("doctor")
    doctor_p.add_argument("--format", dest="fmt", default="terminal", choices=["terminal", "json"])
    doctor_p.add_argument("--agentd-url", default=DEFAULT_AGENTD)
    doctor_p.add_argument("--hook-dir", action="append", help="Directory holding settings.json / mcp.json (repeatable).")
    doctor_p.add_argument("--no-sidecar", action="store_true", help="Skip the /health probe.")
    doctor_p.add_argument("--no-import-check", action="store_true", help="Skip timing the hook adapter import.")
    doctor_p.add_argument("--fix", action="store_true", help="Repair agentd-down, expired credential, stale policy.")
    doctor_p.add_argument("--yes", action="store_true", help="Apply --fix without prompting.")

    audit_p = sub.add_parser("audit")
    audit_p.add_argument("path", nargs="?", default=".", type=Path)
    audit_p.add_argument(
        "--format", dest="fmt", default="terminal",
        choices=["terminal", "json", "sarif", "html"],
    )
    audit_p.add_argument(
        "--changed",
        nargs="*",
        default=None,
        help="Audit only these files (incremental; never a full-repo rescan).",
    )
    audit_p.add_argument(
        "--application",
        type=Path,
        help="Application Contract: audit named surfaces instead of path.",
    )
    audit_p.add_argument("--contract", type=Path, help="TaskContract for targeted re-verification.")

    routes_p = sub.add_parser("routes", help="Resolve FastAPI/Flask/Django routes and their auth boundary.")
    routes_p.add_argument("path", nargs="?", default=".", type=Path)
    routes_p.add_argument("--format", dest="fmt", default="terminal", choices=["terminal", "json"])
    routes_p.add_argument("--unauthenticated", action="store_true", help="Only routes with no auth boundary.")

    verify_p = sub.add_parser("verify")
    verify_p.add_argument("--contract", required=True, type=Path)
    verify_p.add_argument("--evidence", type=Path)
    verify_p.add_argument("--app", type=Path, help="In-process vibe-app fixture interface.")
    verify_p.add_argument("--http", help="vibe-app JSON surface at this base URL.")
    verify_p.add_argument(
        "--tests",
        type=Path,
        metavar="REPO",
        help="Run the target repo's own pytest suite; map results via spec.tests or test names.",
    )
    verify_p.add_argument("--python", help="Interpreter for --tests (default: current).")
    verify_p.add_argument("--replay", action="store_true")
    verify_p.add_argument(
        "--no-audit",
        action="store_true",
        help="Skip scanning the repo for findings (faster first-hour / mapped tests).",
    )

    rec_p = sub.add_parser("reconcile")
    rec_p.add_argument("contract", type=Path)
    rec_p.add_argument("--app", type=Path)

    plan_p = sub.add_parser("authority-plan")
    plan_p.add_argument("--base", required=True, type=Path)
    plan_p.add_argument("--head", required=True, type=Path)
    plan_p.add_argument("--environment", default="production")
    plan_p.add_argument("--approved", action="store_true")
    plan_p.add_argument("--label", dest="labels", action="append", default=[])

    debug_p = sub.add_parser("debug")
    debug_p.add_argument("ref")
    debug_p.add_argument("--contract", type=Path)
    debug_p.add_argument("--evidence", type=Path)
    debug_p.add_argument("--agent", default="unknown")
    debug_p.add_argument("--changed", nargs="*", default=())

    debug_p.add_argument("--app", type=Path)

    trace_p = sub.add_parser("trace")
    trace_p.add_argument("--occurrence", required=True)

    diff_p = sub.add_parser("diff")
    diff_p.add_argument("--base", type=Path, help="Authority-plan base (with --head).")
    diff_p.add_argument("--head", type=Path, help="Authority-plan head (with --base).")
    diff_p.add_argument("--task", help="Intent-aware review of this TaskContract's changed files.")
    diff_p.add_argument("--session", help="Session for --task review (default: task occurrence).")
    diff_p.add_argument("--format", dest="fmt", default="text", choices=["text", "json"])

    test_p = sub.add_parser("test")
    test_p.add_argument("--contract", required=True, type=Path)
    test_p.add_argument("--evidence", type=Path)
    test_p.add_argument("--app", type=Path)
    test_p.add_argument("--http")
    test_p.add_argument("--tests", type=Path, metavar="REPO")
    test_p.add_argument("--python")
    test_p.add_argument("--replay", action="store_true")
    test_p.add_argument("--no-audit", action="store_true")

    inst_p = sub.add_parser("install", help="Write editor/MCP config that calls agentd. Keep agentd running.")
    inst_p.add_argument("--claude", action="store_true", help="Write .claude/settings.json (or --dir).")
    inst_p.add_argument("--mcp", action="store_true", help="Write mcp.json with mcpServers.agentd.")
    inst_p.add_argument("--cursor", action="store_true", help="Write .cursor/hooks.json + mcp.json.")
    inst_p.add_argument("--ide", action="store_true", help="Write .vscode/control-plan.json for the Control Plan panel.")
    inst_p.add_argument("--vscode", action="store_true", help="VS Code Copilot Chat: .vscode/mcp.json")
    inst_p.add_argument("--copilot", action="store_true", help="alias of --vscode plus Copilot CLI .mcp.json")
    inst_p.add_argument("--cline", action="store_true", help="Write .cline/mcp.json")
    inst_p.add_argument("--roo", action="store_true", help="Write .roo/mcp.json")
    inst_p.add_argument("--dir", type=Path, help="Config directory for the chosen host (e.g. .cursor, .claude).")
    inst_p.add_argument("--user", action="store_true", help="Write under the home config for that host.")
    inst_p.add_argument("--actor", default=DEFAULT_ACTOR, help="AGENTD_ACTOR written into hooks/MCP env (default agent:coder).")
    inst_p.add_argument("--agentd-url", default=DEFAULT_AGENTD)
    inst_p.add_argument(
        "--ttl",
        default="8h",
        help="TTL for the capability credential written as AGENTD_TOKEN_FILE (default 8h).",
    )
    inst_p.add_argument("--remove", action="store_true", help="Remove the selected adapter config.")
    inst_p.add_argument("--no-smoke", action="store_true", help="Skip the post-install intercept smoke test.")

    rt_p = sub.add_parser(
        "runtime",
        help="Issue, attenuate, or revoke a short-lived capability credential (runtime projection, not the grant graph).",
    )
    rt_sub = rt_p.add_subparsers(dest="runtime_cmd", required=True)
    issue_p = rt_sub.add_parser("issue", help="Project live grants into a signed credential.")
    issue_p.add_argument("--actor", required=True)
    issue_p.add_argument("--ttl", default="60m")
    issue_p.add_argument("--occurrence")
    issue_p.add_argument("--audience", default="agentd://local")
    issue_p.add_argument("--capability", action="append", dest="capabilities", default=[])
    issue_p.add_argument("--scope", action="append", dest="scopes", default=[])
    issue_p.add_argument("--out", type=Path, help="Write the token here (0600). Default: <root>/credentials/<actor>.")
    issue_p.add_argument("--show", action="store_true", help="Print the raw token to stdout.")
    att_p = rt_sub.add_parser("attenuate", help="Mint a child credential that cannot exceed the parent.")
    att_p.add_argument("--parent", help="Parent token string.")
    att_p.add_argument("--parent-file", type=Path, help="Read the parent token from this file.")
    att_p.add_argument("--actor", required=True, help="Child agent id.")
    att_p.add_argument("--occurrence", required=True, help="New child occurrence. Cannot reuse the parent.")
    att_p.add_argument("--ttl", help="Child TTL; capped by parent expiry.")
    att_p.add_argument("--capability", action="append", dest="capabilities", default=[])
    att_p.add_argument("--scope", action="append", dest="scopes", default=[])
    att_p.add_argument("--out", type=Path)
    att_p.add_argument("--show", action="store_true")
    rev_p = rt_sub.add_parser(
        "revoke",
        help="Drop live jti(s). Stolen tokens fail immediately; remint issues a new slot.",
    )
    rev_p.add_argument("--actor", help="Revoke every live credential for this agent.")
    rev_p.add_argument("--jti", help="Revoke one credential id.")

    ont_p = sub.add_parser("ontology")
    ont_sub = ont_p.add_subparsers(dest="ontology_cmd", required=True)
    ont_sub.add_parser("validate")
    emit_p = ont_sub.add_parser("emit")
    emit_p.add_argument("--out", type=Path)

    snap_p = sub.add_parser("snapshot")
    snap_p.add_argument("--out", type=Path, default=Path("policy.json"))

    wagr_p = sub.add_parser("wagr")
    wagr_sub = wagr_p.add_subparsers(dest="wagr_cmd")
    wagr_sub.add_parser("report")
    export_p = wagr_sub.add_parser("export", help="Redacted partner bundle. No paths or grants.")
    export_p.add_argument("--out", type=Path)

    telemetry_p = sub.add_parser("telemetry", help="Opt-in anonymous product events. Default OFF.")
    telemetry_sub = telemetry_p.add_subparsers(dest="telemetry_cmd", required=True)
    telemetry_sub.add_parser("status")
    enable_p = telemetry_sub.add_parser("enable")
    enable_p.add_argument("--endpoint", help="Optional. Public OSS has none.")
    telemetry_sub.add_parser("disable")

    conf_p = sub.add_parser("conformance", help="Adapter intercept matrix. Not install-succeeds.")
    conf_p.add_argument("--out", type=Path, help="Write matrix.json (default reports/adapter-conformance).")
    conf_p.add_argument("--format", choices=["text", "json"], default="text")
    conf_p.add_argument(
        "--adapter",
        action="append",
        dest="adapters",
        help="Limit the matrix to one adapter. Repeatable. Unknown names are UNSUPPORTED.",
    )

    sbx_p = sub.add_parser(
        "sandbox",
        help="S1 workspace isolation beside agentd. Does not authorize. Does not execute for agentd.",
    )
    sbx_sub = sbx_p.add_subparsers(dest="sandbox_cmd", required=True)
    for name in ("plan", "start"):
        p = sbx_sub.add_parser(name)
        p.add_argument("--task", default="task:sandbox")
        p.add_argument("--contract", type=Path)
        p.add_argument("--level", choices=["S0", "S1", "S2", "S3"])
        p.add_argument("--network", action="store_true")
        p.add_argument("--backend", choices=["linux", "lima", "none", "oci", "gvisor"])
        p.add_argument("--env", action="append", default=[], metavar="NAME=VALUE")
        p.add_argument("--repo", type=Path, default=Path.cwd())
        p.add_argument("--format", choices=["text", "json"], default="text")
    run_p = sbx_sub.add_parser("run")
    run_p.add_argument("--task", default="task:sandbox")
    run_p.add_argument("--contract", type=Path)
    run_p.add_argument("--level", choices=["S0", "S1", "S2", "S3"])
    run_p.add_argument("--network", action="store_true")
    run_p.add_argument("--backend", choices=["linux", "lima", "none", "oci", "gvisor"])
    run_p.add_argument("--env", action="append", default=[], metavar="NAME=VALUE")
    run_p.add_argument("--repo", type=Path, default=Path.cwd())
    run_p.add_argument("--id")
    run_p.add_argument("argv", nargs=argparse.REMAINDER)
    sbx_sub.add_parser("list")
    status_p = sbx_sub.add_parser("status")
    status_p.add_argument("--id", required=True)
    dest_p = sbx_sub.add_parser("destroy")
    dest_p.add_argument("--id")
    dest_p.add_argument("--task")
    dest_p.add_argument("--repo", type=Path, default=Path.cwd())
    sbx_sub.add_parser("coverage")

    rel_p = sub.add_parser("release-check", help="Corpus + adapters + kernel health. Internal bar.")
    rel_p.add_argument("--format", choices=["text", "json"], default="text")
    rel_p.add_argument("--collect-tests", action="store_true", help="Run pytest --collect-only.")
    rel_p.add_argument("--skip-corpus", action="store_true")
    rel_p.add_argument("--skip-adapters", action="store_true")
    rel_p.add_argument("--out", type=Path)
    rel_p.add_argument(
        "--write-status",
        action="store_true",
        help="Rewrite BUILD.md header, README pytest line, and docs/status.md from the BUILD table.",
    )

    task_p = sub.add_parser("task", help="TaskContract lifecycle. Agent claim is not verification.")
    task_sub = task_p.add_subparsers(dest="task_cmd", required=True)
    for name in ("status", "activate"):
        p = task_sub.add_parser(name)
        p.add_argument("--contract", required=True, type=Path)
    claim_p = task_sub.add_parser("claim", help="Record agent_claimed_complete. Does not verify.")
    claim_p.add_argument("--contract", required=True, type=Path)
    claim_p.add_argument("--actor", required=True)
    proof_p = task_sub.add_parser(
        "proof",
        help="Completion report after verify. Agent claim is not a pass.",
    )
    proof_p.add_argument("--contract", required=True, type=Path)
    proof_p.add_argument("--format", dest="fmt", default="text", choices=["text", "json"])
    remaining_p = task_sub.add_parser(
        "remaining",
        help="FIX REMAINING prompt to send the agent back. Does not authorize.",
    )
    remaining_p.add_argument("--contract", required=True, type=Path)
    remaining_p.add_argument("--format", dest="fmt", default="text", choices=["text", "json"])
    task_sub.add_parser("rates", help="Verified / false-completion / regression rates.")
    task_sub.add_parser("scoreboard", help="Per-agent verified / false-completion / regression rates.")

    graph_p = sub.add_parser("graph", help="Deterministic Application Graph facts. AST only.")
    graph_p.add_argument("--app", required=True, type=Path)

    wf_p = sub.add_parser("workflow", help="Named workflow packs: expected vs observed.")
    wf_p.add_argument("--app", required=True, type=Path)
    wf_p.add_argument(
        "--name",
        default="auth-lifecycle",
        help=" | ".join(list_packs()),
    )
    wf_p.add_argument("--actor", default="agent:coder")
    wf_p.add_argument("--task")
    wf_p.add_argument("--occurrence")

    blame_p = sub.add_parser("blame", help="Which agent introduced a finding.")
    blame_p.add_argument("--finding", required=True)

    dec_p = sub.add_parser(
        "dec",
        help="Design decisions (DEC-*). Structured why, not chat memory. Observer, not authorize().",
    )
    dec_sub = dec_p.add_subparsers(dest="dec_cmd", required=True)
    rec_dec = dec_sub.add_parser("record", help="Record a DEC-* row in records.sqlite. Does not mint grants.")
    rec_dec.add_argument("--statement", required=True)
    rec_dec.add_argument("--why", required=True)
    rec_dec.add_argument("--task", help="task:<id> this decision belongs to.")
    rec_dec.add_argument("--workflow", action="append", default=[], dest="workflows")
    rec_dec.add_argument(
        "--conflicts",
        action="append",
        default=[],
        help="Requirement phrase this write must not satisfy. Repeatable.",
    )
    rec_dec.add_argument("--id", dest="decision_id", help="Becomes dec:<slug>. Defaults from --statement.")
    rec_dec.add_argument("--actor", required=True)
    rec_dec.add_argument("--supersedes", help="Prior dec:<id> this replaces.")
    dec_sub.add_parser("list", help="List design decisions.")
    show_dec = dec_sub.add_parser("show", help="Print one DEC-* row as JSON.")
    show_dec.add_argument("decision_id")

    explain_p = sub.add_parser(
        "explain",
        help="Requirement or file inspect from sqlite. Observer, not authorize().",
    )
    explain_p.add_argument("--requirement", help="Required item statement (or a unique substring).")
    explain_p.add_argument("--file", dest="path", help="Changed file to explain.")
    explain_p.add_argument("--task", help="task:<id>. Defaults to the latest TaskContract.")
    explain_p.add_argument("--format", dest="fmt", default="text", choices=["text", "json"])

    handoff_p = sub.add_parser(
        "handoff",
        help="Markdown package: task status, files, unresolved reqs, DECs, authority, last seq.",
    )
    handoff_p.add_argument("--task", help="task:<id>. Defaults to the latest TaskContract.")
    handoff_p.add_argument("--session", help="session:<id>.")
    handoff_p.add_argument("--format", dest="fmt", default="text", choices=["text", "json"])

    ckpt_p = sub.add_parser(
        "checkpoint",
        help="Save or restore agent workspace (git + task/findings/seq). Not keys, not durable policy.",
    )
    ckpt_sub = ckpt_p.add_subparsers(dest="checkpoint_cmd", required=True)
    save_ck = ckpt_sub.add_parser("save", help="Git branch + sqlite copies. Does not copy signing keys.")
    save_ck.add_argument("--name", help="Becomes checkpoint:<slug>.")
    save_ck.add_argument("--actor")
    save_ck.add_argument("--repo", type=Path, help="Git working tree (default: parent of --root).")
    restore_ck = ckpt_sub.add_parser("restore", help="Rewind files + task/findings. Policy and keys stay.")
    restore_ck.add_argument("checkpoint_id")
    restore_ck.add_argument("--actor")
    restore_ck.add_argument("--repo", type=Path)
    ckpt_sub.add_parser("list", help="List saved checkpoints.")

    hunk_p = sub.add_parser(
        "hunk",
        help="REQ / risk / Accept-Reject for one file on Cursor Apply. Not a second diff viewer.",
    )
    hunk_p.add_argument("--file", dest="path", required=True)
    hunk_p.add_argument("--format", dest="fmt", default="text", choices=["text", "json"])

    pr_p = sub.add_parser(
        "pr-check",
        help="GitHub check from task proof. DO NOT MERGE unless verified PASS.",
    )
    pr_p.add_argument("--contract", required=True, type=Path)
    pr_p.add_argument("--format", dest="fmt", default="text", choices=["text", "json", "github"])
    pr_p.add_argument("--comment-out", type=Path, help="Write the PR comment markdown here.")

    daemon_p = sub.add_parser("daemon", help="User-level agentd (LaunchAgent / systemd --user). Loopback only.")
    daemon_sub = daemon_p.add_subparsers(dest="daemon_cmd", required=True)
    daemon_sub.add_parser("install")
    daemon_sub.add_parser("start")
    daemon_sub.add_parser("stop")
    daemon_sub.add_parser("status")
    daemon_sub.add_parser("logs")
    daemon_sub.add_parser("uninstall")

    un_p = sub.add_parser("uninstall", help="Remove adapter hooks and/or the user agentd service.")
    un_p.add_argument("--claude", action="store_true")
    un_p.add_argument("--cursor", action="store_true")
    un_p.add_argument("--mcp", action="store_true")
    un_p.add_argument("--ide", action="store_true")
    un_p.add_argument("--daemon", action="store_true")
    un_p.add_argument("--all", action="store_true")
    un_p.add_argument("--dir", type=Path)
    un_p.add_argument("--user", action="store_true")

    adapter_p = sub.add_parser("adapter", help="Community adapter scaffold. Not authority.")
    adapter_sub = adapter_p.add_subparsers(dest="adapter_cmd", required=True)
    sc_p = adapter_sub.add_parser("scaffold", help="Write hook stub + conformance notes. Idempotent.")
    sc_p.add_argument("name")
    sc_p.add_argument("--repo", type=Path, help="Repository root (default: cwd).")

    sub.add_parser("quickstart", help="60-second PARTIAL / DO NOT MERGE story. Uses the seed fixture, not a new app.")

    corpus_p = sub.add_parser(
        "corpus",
        help="Gold corpus: score the auditor against immutable fixture ground truth.",
    )
    corpus_sub = corpus_p.add_subparsers(dest="corpus_cmd", required=True)
    for name, help_text in (
        ("run", "Run matching fixtures through workflow packs and score."),
        ("score", "Same as run; print corpus metrics."),
    ):
        p = corpus_sub.add_parser(name, help=help_text)
        p.add_argument("--workflow", help="Fixture workflow name or pack name.")
        p.add_argument("--framework", help="fastapi | django | nextjs")
        p.add_argument("--id", dest="fixture_id", help="Single fixture id (PW-01).")
        p.add_argument("--split", choices=["development", "holdout"])
        p.add_argument("--holdout", action="store_true", help="Score holdout fixtures only.")
        p.add_argument("--all", dest="all_splits", action="store_true", help="Score development and holdout together.")
        p.add_argument(
            "--root",
            type=Path,
            help="Corpus directory (default: tests/gold-corpus).",
        )
        p.add_argument("--write-reports", action="store_true")
        p.add_argument("--freeze", action="store_true", help="Score --all and persist reports/gold-corpus.")
        p.add_argument("--compare", type=Path, help="Compare against an accepted baseline.json.")
        p.add_argument("--out", type=Path, help="Report directory (default reports/gold-corpus when --freeze).")
        p.add_argument("--format", choices=["text", "json"], default="text")

    args = parser.parse_args(argv)
    handlers = {
        "init": _cmd_init,
        "validate": _cmd_validate,
        "get": _cmd_get,
        "describe": _cmd_describe,
        "grant": _cmd_grant,
        "request": _cmd_request,
        "approve": _cmd_approve,
        "deny": _cmd_deny,
        "revoke": _cmd_revoke,
        "end-session": _cmd_end_session,
        "check": _cmd_check,
        "why": _cmd_why,
        "status": _cmd_status,
        "watch": _cmd_watch,
        "sync": _cmd_sync,
        "doctor": _cmd_doctor,
        "audit": _cmd_audit,
        "routes": _cmd_routes,
        "verify": _cmd_verify,
        "authority-plan": _cmd_authority_plan,
        "reconcile": _cmd_reconcile,
        "debug": _cmd_debug,
        "trace": _cmd_trace,
        "diff": _cmd_diff,
        "test": _cmd_verify,
        "install": _cmd_install,
        "daemon": _cmd_daemon,
        "uninstall": _cmd_uninstall,
        "adapter": _cmd_adapter,
        "quickstart": _cmd_quickstart,
        "runtime": _cmd_runtime,
        "user": _cmd_user,
        "agent": _cmd_agent,
        "capability": _cmd_capability,
        "ontology": _cmd_ontology,
        "snapshot": _cmd_snapshot,
        "wagr": _cmd_wagr,
        "telemetry": _cmd_telemetry,
        "conformance": _cmd_conformance,
        "release-check": _cmd_release_check,
        "sandbox": _cmd_sandbox,
        "task": _cmd_task,
        "graph": _cmd_graph,
        "workflow": _cmd_workflow,
        "blame": _cmd_blame,
        "explain": _cmd_explain,
        "handoff": _cmd_handoff,
        "checkpoint": _cmd_checkpoint,
        "hunk": _cmd_hunk,
        "pr-check": _cmd_pr_check,
        "dec": _cmd_dec,
        "corpus": _cmd_corpus,
    }
    return handlers[args.command](args)


def _add_lifetime_args(parser: argparse.ArgumentParser, *, durable: bool = False) -> None:
    parser.add_argument(
        "--session",
        help="Bind this grant to a chat (session:<id> or a raw id). Expires with that chat.",
    )
    parser.add_argument(
        "--valid-until",
        dest="valid_until",
        help="ISO-8601 expiry (UTC if no timezone). Durable grants also accept this.",
    )
    if durable:
        parser.add_argument(
            "--durable",
            action="store_true",
            help="Promote a session request to project policy (outlasts the chat).",
        )


def _add_constraint_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--constraint",
        action="append",
        default=None,
        help=(
            "Repeatable. field.operator=value "
            "(amount.maximum=1000, to.const=acc_456, currency.in=USD,EUR) "
            "or a JSON object. Tightest of agent/server wins."
        ),
    )


def _add_auth_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--actor", required=True)
    parser.add_argument("--tool", required=True)
    parser.add_argument("--target")
    parser.add_argument("--occurrence")
    parser.add_argument(
        "--arg",
        action="append",
        default=None,
        dest="arguments",
        help="Repeatable tool input for constraints: --arg amount=500 --arg to=acc_456",
    )


def _constraints_from_args(args: argparse.Namespace) -> dict | None:
    flags = getattr(args, "constraint", None)
    if not flags:
        return None
    return merge_constraint_flags(flags)


def _workspace(args: argparse.Namespace) -> Workspace:
    return Workspace(args.root)


def _touch_wagr(ws: Workspace) -> None:
    record_repo(ws.root, str(Path.cwd().resolve()))


_TERMINAL_GRANT = frozenset({"revoked", "denied", "expired", "superseded"})


def _ensure_user(store, name: str) -> str:
    entity_id = make_id(Kind.USER, name)
    if store.get(entity_id) is None:
        return store.register_user(name)
    return entity_id


def _ensure_agent(store, name: str, *, serves: str) -> str:
    entity_id = make_id(Kind.AGENT, name)
    if store.get(entity_id) is None:
        return store.register_agent(name, serves=serves)
    return entity_id


def _has_open_grant(store, principal: str, capability_id: str) -> bool:
    for auth in store.by_kind(Kind.AUTHORIZATION):
        if auth.properties.get("principal") != principal:
            continue
        if capability_id not in store.granted_capabilities(auth.id):
            continue
        if store.authorization_status(auth) not in _TERMINAL_GRANT:
            return True
    return False


def _ensure_grant(store, *, principal: str, capability_id: str, grantor: str) -> None:
    if not _has_open_grant(store, principal, capability_id):
        store.grant(principal=principal, capability_id=capability_id, grantor=grantor)


def _seed_demo(ws: Workspace) -> tuple[str, str, str, str, str]:
    """Idempotent --demo: coder/files plus the starter Agent Contract (billing/customer.read)."""
    owner = _ensure_user(ws.entities, "owner")
    coder = _ensure_agent(ws.entities, "coder", serves=owner)
    billing = _ensure_agent(ws.entities, "billing", serves=owner)
    files = ws.entities.register_capability("files", tools=["read_file", "write_file"])
    customer = ws.entities.register_capability("customer.read", tools=["customer.read"])
    _ensure_grant(ws.entities, principal=coder, capability_id=files, grantor=owner)
    _ensure_grant(ws.entities, principal=billing, capability_id=customer, grantor=owner)
    return owner, coder, billing, files, customer


def _cmd_init(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    record_event(ws.root, "init_started")
    if args.demo:
        owner, coder, billing, files, customer = _seed_demo(ws)
        print(f"demo owner={owner} agent={coder} capability={files}")
        print(f"demo owner={owner} agent={billing} capability={customer}")
    elif getattr(args, "yes", False):
        seeded = seed_default(ws)
        print(f"action={seeded.get('action') or 'created'}")
        print(f"owner={seeded['owner']} agent={seeded['agent']} capability={seeded['capability']}")
        print("identity=signed_runtime (issue on install)")
    ws.entities.close()
    ws.entities.persist_owl()
    record_install(ws.root, kind="init")
    _touch_wagr(ws)
    print(f"initialized {ws.root}")
    if getattr(args, "start_daemon", False):
        info = install_daemon(ws.root)
        started = start_daemon()
        print(f"daemon={info.get('kind')} action={info.get('action')}")
        print(f"agentd={'RUNNING' if started.get('ok') else 'NOT STARTED'}")
    elif not args.demo and not getattr(args, "yes", False):
        print("next: agentctl init --yes")
        print("or:   agentctl init --demo")
    else:
        print("next: agentctl install --claude")
    record_event(ws.root, "init_completed")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    doc = yaml.safe_load(args.path.read_text(encoding="utf-8")) or {}
    if doc.get("kind") == "TaskContract" or doc.get("apiVersion"):
        try:
            contract = load_task_contract(args.path)
        except TaskLifecycleError as exc:
            print(f"invalid: {exc}")
            return 1
        if not contract["required"]:
            print("invalid: TaskContract spec.required is empty")
            return 1
        print(
            f"ok task {contract['id'] or args.path} required={len(contract['required'])} "
            f"status={contract['status']} version={contract['version']}"
        )
        return 0
    missing = [key for key in ("id", "capabilities") if not doc.get(key)]
    if missing:
        print("invalid: missing " + ", ".join(missing))
        return 1
    print(f"ok agent {doc['id']}")
    return 0


def _cmd_get(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    if args.what == "users":
        rows = ws.entities.list_users()
        if args.format == "json":
            print(json.dumps(rows, indent=2))
            return 0
        for row in rows:
            print(f"{row['id']}\tlabel={row['label']}")
        return 0
    if args.what == "agents":
        rows = ws.entities.list_agents()
        if args.format == "json":
            print(json.dumps(rows, indent=2))
            return 0
        for row in rows:
            serves = row.get("serves") or "-"
            print(f"{row['id']}\tlabel={row['label']}\tserves={serves}")
        return 0
    if args.what == "capabilities":
        rows = ws.capability_catalog()
        if args.format == "json":
            print(json.dumps(rows, indent=2))
            return 0
        for row in rows:
            tools = ",".join(row["tools"]) or "-"
            risk = row.get("risk") or "standard"
            print(
                f"{row['id']}\ttools={tools}\trisk={risk}"
                f"\tgrant_status={row['grant_status']}\tgrants={len(row['grants'])}"
            )
        return 0
    if args.what == "grants":
        rows = ws.grant_catalog()
        if args.format == "json":
            print(json.dumps(rows, indent=2))
            return 0
        for row in rows:
            cap = row["capability"]
            cap_s = ",".join(cap) if isinstance(cap, list) else cap
            tools = ",".join(row["tools"]) or "-"
            scope = ",".join(row["scope"]) or "-"
            constraints = row.get("constraints_text") or "-"
            lifetime = row.get("lifetime") or "durable"
            session = row.get("session") or "-"
            version = row.get("version") or 1
            risk = row.get("risk") or "standard"
            print(
                f"{row['id']}\tprincipal={row['principal']}\tcapability={cap_s}"
                f"\ttools={tools}\trisk={risk}\tgrantor={row['grantor']}"
                f"\tgrant_status={row['grant_status']}"
                f"\tversion={version}\tlifetime={lifetime}\tsession={session}"
                f"\tscope={scope}\tconstraints={constraints}"
            )
        return 0
    return 0


def _print_principal(report: dict) -> None:
    print(report["id"])
    print(f"action={report.get('action') or 'created'}")
    if report.get("kind"):
        print(f"kind={report['kind']}")
    if "serves" in report:
        print(f"serves={report.get('serves') or '-'}")


def _cmd_user(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    name = args.name
    if not name:
        print("usage: agentctl user [create] --name NAME")
        return 1
    try:
        if getattr(args, "user_cmd", None) == "create":
            created = ws.entities.create_user(name)
            _print_principal({"id": created, "action": "created", "kind": "user"})
        else:
            _print_principal(ws.entities.apply_user(name))
    except PrincipalExistsError as exc:
        print(f"exists: {exc}")
        return 1
    ws.project()
    return 0


def _cmd_agent(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    name = args.name
    serves = getattr(args, "serves", None)
    if not name:
        print("usage: agentctl agent [create] --name NAME --serves USER")
        return 1
    try:
        if getattr(args, "agent_cmd", None) == "create":
            if not serves:
                print("usage: agentctl agent create --name NAME --serves USER")
                return 1
            created = ws.entities.create_agent(name, serves=serves)
            _print_principal(
                {
                    "id": created,
                    "action": "created",
                    "kind": "agent",
                    "serves": ws.entities.served_user(created) or None,
                }
            )
        else:
            _print_principal(ws.entities.apply_agent(name, serves=serves))
    except PrincipalExistsError as exc:
        print(f"exists: {exc}")
        return 1
    except KeyError as exc:
        print(f"not found: {exc}")
        return 1
    except GrantLifecycleError as exc:
        print(str(exc))
        return 1
    ws.project()
    return 0


def _cmd_describe(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    described = ws.describe_capability(args.entity_id)
    if described is not None:
        print(json.dumps(described, indent=2))
        return 0
    grants = [row for row in ws.grant_catalog() if row["id"] == args.entity_id]
    if grants:
        print(json.dumps(grants[0], indent=2))
        return 0
    entity = ws.entities.get(args.entity_id)
    if entity is None:
        print(f"not found: {args.entity_id}")
        return 1
    payload = entity.model_dump(mode="json")
    if entity.kind == Kind.AGENT:
        payload["serves"] = ws.entities.served_user(entity.id) or None
    print(json.dumps(payload, indent=2))
    return 0


def _print_capability_diff(diff: dict) -> None:
    added = ",".join(diff.get("added") or []) or "-"
    removed = ",".join(diff.get("removed") or []) or "-"
    print(diff["id"])
    print(f"action={diff.get('action') or 'diff'}")
    print(f"tools_version={diff.get('tools_version') or 0}")
    print(f"added={added}")
    print(f"removed={removed}")
    print(f"risk={diff.get('risk') or 'standard'}")
    live = diff.get("live_grants") or []
    print(f"live_grants={len(live)}")
    for row in live:
        print(f"principal={row['principal']} {row['id']} grant_status={row['grant_status']}")
    if diff.get("expands"):
        print("AUTHORITY EXPANSION")
    if diff.get("risk") == "critical":
        unrestricted = ",".join(diff.get("unrestricted_shell") or []) or "bash"
        print(f"unrestricted_shell={unrestricted}")
        print(f"prefer={diff.get('prefer') or 'bash:<program>'}")
        print("RISK CRITICAL")


def _print_unrestricted_shell_refusal(report: dict) -> None:
    payload = {**report, "action": report.get("action") or "refused"}
    if "added" in payload or "after" in payload:
        _print_capability_diff(payload)
    else:
        print(payload.get("id") or "")
        print(f"action={payload.get('action') or 'refused'}")
        print(f"risk={payload.get('risk') or 'critical'}")
        unrestricted = ",".join(payload.get("unrestricted_shell") or []) or "bash"
        print(f"unrestricted_shell={unrestricted}")
        print(f"prefer={payload.get('prefer') or 'bash:<program>'}")
        print("RISK CRITICAL")
    print(
        "refused: unrestricted bash is risk:critical. "
        "Prefer --tool bash:git. Re-run with --allow-unrestricted-shell"
    )


def _cmd_capability(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    cmd = getattr(args, "capability_cmd", None)
    name = args.name
    tools = list(args.tools or [])
    allow = bool(getattr(args, "allow_expansion", False))
    allow_shell = bool(getattr(args, "allow_unrestricted_shell", False))
    if not name or not tools:
        print("usage: agentctl capability [create|update|diff] --name NAME --tool T")
        return 1
    try:
        if cmd == "diff":
            _print_capability_diff(ws.entities.diff_capability(name, tools=tools))
            return 0
        if cmd == "create":
            preview = ws.entities.diff_capability(name, tools=tools)
            cap_id = ws.entities.create_capability(
                name, tools=tools, allow_unrestricted_shell=allow_shell
            )
            created = ws.entities.get(cap_id)
            preview["action"] = "created"
            preview["exists"] = True
            preview["tools_version"] = int(
                (created.properties.get("tools_version") or "1") if created else "1"
            )
            _print_capability_diff(preview)
            ws.project()
            return 0
        if cmd == "update":
            _print_capability_diff(
                ws.entities.update_capability(
                    name,
                    tools=tools,
                    allow_expansion=allow,
                    allow_unrestricted_shell=allow_shell,
                )
            )
            ws.project()
            return 0
        _print_capability_diff(
            ws.entities.apply_capability(
                name,
                tools=tools,
                allow_expansion=allow,
                allow_unrestricted_shell=allow_shell,
            )
        )
        ws.project()
        return 0
    except CapabilityExistsError as exc:
        print(f"exists: {exc}")
        return 1
    except UnrestrictedShellError as exc:
        _print_unrestricted_shell_refusal(exc.diff)
        return 1
    except CapabilityExpansionError as exc:
        exc.diff["action"] = "refused"
        _print_capability_diff(exc.diff)
        print("refused: re-run with --allow-expansion to add tools to a granted capability")
        return 1
    except KeyError as exc:
        print(f"not found: {exc}")
        return 1


def _cmd_grant(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    try:
        auth_id = ws.entities.grant(
            principal=args.principal,
            capability_id=args.capability,
            grantor=args.grantor,
            scoped_to=list(args.scoped_to or []),
            must_confirm=args.must_confirm,
            constraints=_constraints_from_args(args),
            session=getattr(args, "session", None),
            valid_until=getattr(args, "valid_until", None),
            allow_unrestricted_shell=bool(
                getattr(args, "allow_unrestricted_shell", False)
            ),
        )
    except UnrestrictedShellError as exc:
        _print_unrestricted_shell_refusal(exc.diff)
        return 1
    except ConstraintError as exc:
        print(str(exc))
        return 1
    except GrantLifecycleError as exc:
        print(str(exc))
        return 1
    print(auth_id)
    auth = ws.entities.get(auth_id)
    if auth is not None:
        print(f"version={ws.entities.grant_version(auth_id)}")
        print(f"grant_status={ws.entities.authorization_status(auth)}")
        predecessor = auth.properties.get("supersedes") or ""
        if predecessor:
            print(f"supersedes={predecessor}")
    ws.project()
    return 0


def _cmd_request(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    try:
        auth_id = ws.entities.request(
            principal=args.principal,
            capability_id=args.capability,
            scoped_to=list(args.scoped_to or []),
            must_confirm=args.must_confirm,
            constraints=_constraints_from_args(args),
            session=getattr(args, "session", None),
            valid_until=getattr(args, "valid_until", None),
        )
    except KeyError:
        print(f"not found: {args.capability}")
        return 1
    except (ConstraintError, GrantLifecycleError) as exc:
        print(str(exc))
        return 1
    ws.project()
    print(auth_id)
    auth = ws.entities.get(auth_id)
    status = ws.entities.authorization_status(auth) if auth else "pending"
    print(f"grant_status={status}")
    print(f"version={ws.entities.grant_version(auth_id)}")
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    return _lifecycle(args, "approve")


def _cmd_deny(args: argparse.Namespace) -> int:
    return _lifecycle(args, "deny")


def _cmd_revoke(args: argparse.Namespace) -> int:
    return _lifecycle(args, "revoke")


def _lifecycle(args: argparse.Namespace, action: str) -> int:
    ws = _workspace(args)
    try:
        if action == "approve":
            ws.entities.approve(
                args.authorization_id,
                by=args.by,
                constraints=_constraints_from_args(args),
                session=getattr(args, "session", None),
                durable=bool(getattr(args, "durable", False)),
                valid_until=getattr(args, "valid_until", None),
            )
        elif action == "deny":
            ws.entities.deny(args.authorization_id, by=args.by)
        else:
            ws.entities.revoke(args.authorization_id, revoked_by=args.by)
    except KeyError:
        print(f"not found: {args.authorization_id}")
        return 1
    except (GrantLifecycleError, ConstraintError) as exc:
        print(str(exc))
        return 1
    ws.project()
    print(f"{action}d {args.authorization_id}")
    return 0


def _cmd_end_session(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    try:
        ended = ws.entities.end_session(args.session, by=args.by)
    except GrantLifecycleError as exc:
        print(str(exc))
        return 1
    ws.project()
    print(f"ended {len(ended)} session grant(s) for {args.session}")
    for auth_id in ended:
        print(auth_id)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    return _print_decision(args, include_why=False)


def _cmd_why(args: argparse.Namespace) -> int:
    return _print_decision(args, include_why=True)


def _print_decision(args: argparse.Namespace, *, include_why: bool) -> int:
    ws = _workspace(args)
    try:
        arguments = parse_arg_flags(args.arguments)
    except ConstraintError as exc:
        print(f"outcome=deny\nreason=invalid_arguments\n{exc}")
        return 1
    try:
        decision = ws.authorize(
            args.actor,
            args.tool,
            args.target,
            args.occurrence,
            arguments=arguments,
        )
    except TrustIntegrityError as exc:
        print(f"outcome=deny\nreason=trust_integrity\n{exc}")
        return 1
    print(f"outcome={decision.outcome}")
    print(f"allowed={str(decision.allowed).lower()}")
    if decision.denied_reason:
        print(f"reason={decision.denied_reason}")
    if include_why or decision.outcome in {"allow", "confirm"}:
        if decision.why:
            print(json.dumps(decision.why.model_dump(), indent=2))
    return 0 if decision.outcome == "allow" else 1


def _cmd_status(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    desired = ws.sync_policy()
    print(f"root={ws.root}")
    print(f"agents={len(ws.agents())}")
    print(f"grants={len(ws.grants())}")
    print(f"seq={ws.trust.seq()}")
    print(f"store_id={ws.trust.store_id}")
    print(f"clock={ws.clock.watermark or 'unset'}")
    print(f"desired_policy_version={desired['desired_policy_version']}")
    runtime = policy_remote(getattr(args, "agentd_url", DEFAULT_AGENTD), timeout=1.5)
    if runtime.get("kid") and runtime["kid"] != ws.trust.kid:
        print("runtime_policy_version=-")
        print("status=FOREIGN")
        return 0
    if not runtime.get("status") or runtime.get("status") == "UNREACHABLE" or runtime.get("ok") is False:
        print("runtime_policy_version=-")
        print("status=UNREACHABLE")
    else:
        print(f"runtime_policy_version={runtime.get('runtime_policy_version', '-')}")
        print(f"status={runtime.get('status')}")
    summary = workspace_summary(
        ws,
        agentd_url=getattr(args, "agentd_url", DEFAULT_AGENTD),
        adapters=detect_adapters(),
    )
    print()
    print(render_summary(summary))
    return 0 if runtime.get("status") not in {"STALE"} else 1


def _cmd_watch(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    return run_watch(
        ws,
        session=getattr(args, "session", None),
        task=getattr(args, "task", None),
        why=bool(getattr(args, "why", False)),
        changes=bool(getattr(args, "changes", False)),
        findings=bool(getattr(args, "findings", False)),
        follow=bool(getattr(args, "follow", False)),
        fmt=getattr(args, "fmt", "text"),
        limit=int(getattr(args, "limit", 20) or 20),
    )


def _cmd_sync(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    desired = ws.sync_policy()
    runtime = sync_remote(args.agentd_url)
    status = runtime.get("status") or "UNREACHABLE"
    print(f"desired_policy_version={desired['desired_policy_version']}")
    print(f"runtime_policy_version={runtime.get('runtime_policy_version', '-')}")
    print(f"status={status}")
    if status == "STALE":
        print("reload required")
        return 1
    if status == "UNREACHABLE":
        print(runtime.get("reason") or "sidecar unreachable")
        return 1
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    hook_dirs = [Path(d) for d in (getattr(args, "hook_dir", None) or [])] or None
    report = run_doctor(
        ws,
        agentd_url=getattr(args, "agentd_url", DEFAULT_AGENTD),
        hook_dirs=hook_dirs,
        probe_sidecar=not getattr(args, "no_sidecar", False),
        measure_import=not getattr(args, "no_import_check", False),
    )
    if getattr(args, "fix", False):
        repair = repair_doctor(
            ws,
            report,
            agentd_url=getattr(args, "agentd_url", DEFAULT_AGENTD),
            apply=bool(getattr(args, "yes", False) or getattr(args, "fix", False)),
        )
        if repair.get("planned"):
            print("Repair available")
            for item in repair["planned"]:
                print(f"✓ {item}")
        if repair.get("applied"):
            record_event(ws.root, "doctor_repaired")
            report = run_doctor(
                ws,
                agentd_url=getattr(args, "agentd_url", DEFAULT_AGENTD),
                hook_dirs=hook_dirs,
                probe_sidecar=not getattr(args, "no_sidecar", False),
                measure_import=not getattr(args, "no_import_check", False),
            )
            print("REPAIRED" if report.errors else "READY")
        elif repair.get("planned"):
            record_event(ws.root, "doctor_failed")
    if getattr(args, "fmt", "terminal") == "json":
        print(json.dumps(report.as_dict(), indent=2, default=str))
        return 1 if report.errors else 0
    for check in report.errors:
        print(f"doctor FAIL: {check.detail}")
    for check in report.warnings:
        print(f"doctor WARN: {check.detail}")
    if report.errors:
        return 1
    print("doctor OK")
    print(f"entities={ws.root / 'entities.sqlite'}")
    print(f"kid={ws.trust.kid}")
    print(f"seq={ws.trust.seq()}")
    journey = report.facts.get("journey") or {}
    nxt = journey.get("next")
    if nxt:
        print(f"next: {nxt}")
        print(f"why: {journey.get('reason')}")
    for check in report.checks:
        if check.ok:
            print(f"ok: {check.name}: {check.detail}")
    _touch_wagr(ws)
    return 0


def _persist_outcome(ws: Workspace, outcome: dict, contract_path: Path) -> None:
    task_id = str(outcome.get("task") or contract_path)
    evidence = outcome.get("evidence") or {}
    collectors = outcome.get("collectors") or ["workflow-probe"]
    support = outcome.get("evidence_support") or {}
    for req, value in evidence.items():
        passed = value if isinstance(value, bool) else None
        ws.records.record_evidence(
            f"ev:{req}",
            requirement_id=str(req),
            kind=str(collectors[0]),
            passed=passed,
            summary=str(value),
            locator=", ".join(support.get(req) or []) or None,
        )
        ws.records.upsert_requirement(
            f"req:{req}",
            task_id=task_id,
            statement=str(req),
            critical=any(marker in str(req).lower() for marker in CRITICAL),
        )
    for finding in outcome.get("findings") or []:
        ws.records.upsert_finding(finding)
    ws.records.set_runtime("last_verify", json.dumps(outcome, default=str))


def _cmd_audit(args: argparse.Namespace) -> int:
    findings: list = []
    if getattr(args, "application", None):
        doc = load_application_contract(args.application)
        surfaces = doc.get("surfaces") or [args.path]
        for surface in surfaces:
            findings.extend(audit_tree(surface, changed=args.changed))
    else:
        findings = audit_tree(args.path, changed=args.changed)
    ws = _workspace(args)
    for finding in findings:
        ws.records.upsert_finding(finding)
    print(render_findings(findings, args.fmt), end="")
    if args.changed:
        plan = plan_incremental(
            list(args.changed),
            contract_path=getattr(args, "contract", None),
            root=args.path,
        )
        print(json.dumps({"incremental": plan}, indent=2))
        if getattr(args, "contract", None) and getattr(args, "path", None):
            app_root = args.path
            if Path(app_root).is_file():
                app_root = Path(app_root).parent
            try:
                outcome = collect_from_app(app_root, contract_path=args.contract)
            except FileNotFoundError:
                return 1 if findings else 0
            targeted = set(plan["requirements"])
            if targeted:
                outcome["failed"] = [item for item in outcome.get("failed") or [] if item in targeted or item.startswith("forbidden:")]
            _bind_lifecycle(ws, outcome, args.contract)
            _persist_outcome(ws, outcome, args.contract)
            print(json.dumps({"targeted_verify": outcome}, indent=2, default=str))
            return 1 if findings or outcome.get("result") != "PASS" else 0
    return 1 if findings else 0


def _cmd_routes(args: argparse.Namespace) -> int:
    routes = extract_routes(args.path)
    if args.unauthenticated:
        routes = [route for route in routes if not route.authenticated]
    if args.fmt == "json":
        print(json.dumps([route.as_dict() for route in routes], indent=2))
    else:
        print(f"routes: {len(routes)}")
        for route in routes:
            flag = "auth" if route.authenticated else "OPEN"
            protected = " protected" if route.protected else ""
            print(
                f"[{flag}]{protected} {','.join(route.methods)} {route.path}  "
                f"{route.framework}:{route.function}  ({route.confidence}) {route.auth_basis}"
            )
    open_protected = [route for route in routes if route.protected and not route.authenticated]
    return 1 if open_protected else 0


def _cmd_verify(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    if getattr(args, "replay", False):
        raw = ws.records.get_runtime("last_verify")
        if not raw:
            print("verify --replay requires a prior verify")
            return 2
        previous = json.loads(raw)
        contract = load_task_contract(args.contract)
        outcome = verify_task(
            contract["required"],
            previous.get("evidence") or {},
            forbidden=contract["forbidden"],
        )
        outcome["task"] = contract["id"]
        outcome["replayed"] = True
        outcome["evidence"] = previous.get("evidence")
    elif getattr(args, "http", None):
        outcome = collect_from_http(
            args.http,
            contract_path=args.contract,
            app_root=getattr(args, "app", None),
        )
    elif getattr(args, "tests", None):
        outcome = collect_from_tests(
            args.tests,
            contract_path=args.contract,
            python=getattr(args, "python", None),
            with_audit=not getattr(args, "no_audit", False),
        )
    elif getattr(args, "app", None):
        outcome = collect_from_app(args.app, contract_path=args.contract)
        try:
            contract = load_task_contract(args.contract)
            lifecycle = run_auth_lifecycle(
                load_app(Path(args.app)),
                ws.records,
                actor=contract.get("assigned_agent") or "agent:coder",
                task=contract.get("id"),
                occurrence=contract.get("occurrence"),
            )
            outcome["workflow"] = lifecycle
            outcome["findings"] = list(outcome.get("findings") or []) + list(lifecycle.get("findings") or [])
        except Exception:
            pass
    elif getattr(args, "evidence", None):
        outcome = verify_contract_file(args.contract, args.evidence)
    else:
        print("verify requires --tests, --app, --http, --evidence, or --replay")
        return 2
    _bind_lifecycle(ws, outcome, args.contract)
    _persist_outcome(ws, outcome, args.contract)
    _touch_wagr(ws)
    print(json.dumps(outcome, indent=2, default=str))
    return 0 if outcome["result"] == "PASS" else 1


def _bind_lifecycle(ws: Workspace, outcome: dict, contract_path: Path) -> None:
    contract = load_task_contract(contract_path)
    row = apply_verify(
        ws.records,
        contract,
        contract_path.read_text(encoding="utf-8"),
        str(outcome.get("result") or "UNKNOWN"),
    )
    outcome["task"] = contract["id"] or outcome.get("task")
    outcome["status"] = row["status"]
    outcome["version"] = row["version"]
    outcome["claimed"] = row["claimed"]
    outcome["agent_claimed"] = "COMPLETE" if row["claimed"] else None
    outcome["occurrence"] = row.get("occurrence") or contract.get("occurrence")
    outcome["assigned_agent"] = row.get("assigned_agent") or contract.get("assigned_agent")


def _cmd_workflow(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    app_root = Path(args.app)
    try:
        payload = run_workflow(
            args.name,
            load_app(app_root),
            ws.records,
            actor=args.actor,
            task=args.task,
            occurrence=args.occurrence,
            source_root=str(app_root),
        )
    except KeyError:
        print(f"unknown workflow pack: {args.name}")
        return 2
    payload["auth_states"] = extract_auth_states(app_root)
    payload["auth_findings"] = auth_state_findings(app_root)
    print(json.dumps(payload, indent=2, default=str))
    return 0 if payload.get("result") == "PASS" else 1


def _cmd_blame(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    payload = introduced_by(ws.records, args.finding)
    print(json.dumps(payload, indent=2, default=str))
    return 0 if payload.get("agent") else 1


def _cmd_dec(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    if args.dec_cmd == "record":
        try:
            row = record_decision(
                ws.records,
                statement=args.statement,
                why=args.why,
                task=getattr(args, "task", None),
                workflows=list(args.workflows or []),
                conflicts=list(args.conflicts or []),
                actor=args.actor,
                decision_id=getattr(args, "decision_id", None),
                supersedes=getattr(args, "supersedes", None),
            )
        except (KeyError, ValueError) as exc:
            print(str(exc))
            return 2
        print(row["id"])
        return 0
    if args.dec_cmd == "list":
        print(render_list(ws.records.list_design_decisions()), end="")
        return 0
    row = ws.records.get_design_decision(args.decision_id)
    if row is None:
        alt = args.decision_id if ":" in args.decision_id else f"dec:{args.decision_id}"
        row = ws.records.get_design_decision(alt)
    if row is None:
        print(f"unknown design decision {args.decision_id}")
        return 1
    print(json.dumps(row, indent=2, default=str))
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    if args.requirement and args.path:
        print("explain accepts --requirement or --file, not both")
        return 2
    if args.requirement:
        bundle = explain_requirement(ws, args.requirement, task_id=getattr(args, "task", None))
        if getattr(args, "fmt", "text") == "json":
            print(json.dumps(bundle, indent=2, default=str))
        else:
            print(render_requirement(bundle), end="")
        return 0
    if args.path:
        bundle = explain_file(ws, args.path, task_id=getattr(args, "task", None))
        if getattr(args, "fmt", "text") == "json":
            print(json.dumps(bundle, indent=2, default=str))
        else:
            print(render_file(bundle), end="")
        return 0
    print("explain requires --requirement or --file")
    return 2


def _cmd_handoff(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    bundle = build_handoff(ws, task=getattr(args, "task", None), session=getattr(args, "session", None))
    if getattr(args, "fmt", "text") == "json":
        print(json.dumps(bundle, indent=2, default=str))
    else:
        print(render_handoff(bundle), end="")
    return 0


def _cmd_checkpoint(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    repo = getattr(args, "repo", None)
    if args.checkpoint_cmd == "list":
        print(json.dumps(list_checkpoints(ws), indent=2, default=str))
        return 0
    if args.checkpoint_cmd == "save":
        row = save_checkpoint(
            ws,
            repo=repo,
            name=getattr(args, "name", None),
            actor=getattr(args, "actor", None),
        )
        print(json.dumps(row, indent=2, default=str))
        return 0
    try:
        row = restore_checkpoint(
            ws,
            args.checkpoint_id,
            repo=repo,
            actor=getattr(args, "actor", None),
        )
    except CheckpointError as exc:
        print(str(exc))
        return 1
    print(json.dumps(row, indent=2, default=str))
    return 0


def _cmd_hunk(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    note = annotate_path(args.path, records=ws.records, root=str(ws.root))
    if getattr(args, "fmt", "text") == "json":
        print(json.dumps(note, indent=2, default=str))
    else:
        print(render_hunk(note))
    return 0


def _cmd_pr_check(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    contract = load_task_contract(args.contract)
    result = run_pr_check(ws, contract)
    fmt = getattr(args, "fmt", "text")
    comment = result.get("comment") or ""
    out = getattr(args, "comment_out", None)
    if out:
        Path(out).write_text(str(comment), encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write(str(comment))
    github_out = os.environ.get("GITHUB_OUTPUT")
    if github_out:
        with Path(github_out).open("a", encoding="utf-8") as handle:
            handle.write(f"recommendation={result.get('recommendation')}\n")
            handle.write(f"conclusion={result.get('conclusion')}\n")
    if fmt == "json":
        printable = {key: value for key, value in result.items() if key != "proof"}
        printable["proof"] = {
            "task": (result.get("proof") or {}).get("task"),
            "verified_result": (result.get("proof") or {}).get("verified_result"),
            "recommendation": result.get("recommendation"),
        }
        print(json.dumps(printable, indent=2, default=str))
    elif fmt == "github":
        print(render_github(result), end="")
    else:
        print(f"recommendation={result.get('recommendation')}")
        print(f"conclusion={result.get('conclusion')}")
        print(result.get("summary") or "")
    return 0 if result.get("recommendation") == "MERGE" else 1


def _cmd_corpus(args: argparse.Namespace) -> int:
    freeze = bool(getattr(args, "freeze", False))
    all_splits = bool(getattr(args, "all_splits", False) or freeze)
    try:
        scored = run_corpus(
            Path(args.root) if getattr(args, "root", None) else None,
            workflow=args.workflow,
            framework=args.framework,
            fixture_id=args.fixture_id,
            split=args.split,
            holdout=args.holdout,
            all_splits=all_splits,
        )
    except CorpusError as exc:
        print(str(exc))
        return 2
    if freeze or args.write_reports:
        dest = args.out or (
            DEFAULT_BASELINE_DIR
            if freeze and not getattr(args, "root", None)
            else Path("reports/gold-corpus")
            if freeze
            else (corpus_root(Path(args.root) if getattr(args, "root", None) else None) / "reports")
        )
        header = reproducibility_header()
        if freeze:
            from agentctl.release import collect_pytest_count

            try:
                header["tests_collected"] = collect_pytest_count()
            except RuntimeError:
                pass
            scored["header"] = header
            write_baseline(scored, dest, header=header)
        else:
            scored["header"] = header
            write_reports(scored, dest)
    compare_path = getattr(args, "compare", None)
    if compare_path:
        result = compare_baseline(scored, load_baseline(compare_path))
        print(render_compare(result))
        if not result.get("ok"):
            return 1
    if args.format == "json":
        printable = {key: value for key, value in scored.items() if key != "runs"}
        print(json.dumps(printable, indent=2, default=str))
    else:
        print(render_score(scored))
    return 0 if scored.get("seed_ok") else 1


def _cmd_graph(args: argparse.Namespace) -> int:
    graph = extract_application_graph(args.app)
    graph["auth_states"] = extract_auth_states(args.app)
    print(json.dumps(graph, indent=2, default=str))
    return 0


def _cmd_task(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    if args.task_cmd == "rates":
        print(json.dumps(completion_report(ws.records), indent=2))
        return 0
    if args.task_cmd == "scoreboard":
        print(json.dumps(scoreboard(ws.records), indent=2))
        return 0
    try:
        contract = load_task_contract(args.contract)
        body = args.contract.read_text(encoding="utf-8")
        row = sync_contract(ws.records, contract, body)
        if args.task_cmd == "activate":
            row = activate(ws.records, row["id"])
        elif args.task_cmd == "claim":
            row = claim_complete(ws.records, ws.claims, row["id"], actor=args.actor)
        elif args.task_cmd in {"proof", "remaining"}:
            bundle = build_proof(ws, contract)
            remaining = list((bundle.get("requirements") or {}).get("failed") or []) + list(
                (bundle.get("requirements") or {}).get("unknown") or []
            )
            if args.task_cmd == "proof":
                if getattr(args, "fmt", "text") == "json":
                    print(json.dumps(bundle, indent=2, default=str))
                else:
                    print(render_proof(bundle), end="")
                return 0 if bundle.get("recommendation") == "MERGE" else 1
            if getattr(args, "fmt", "text") == "json":
                print(
                    json.dumps(
                        {
                            "task": bundle.get("task"),
                            "verified_result": bundle.get("verified_result"),
                            "remaining": remaining,
                            "passing": (bundle.get("requirements") or {}).get("passing"),
                            "prompt": render_send_back(bundle),
                        },
                        indent=2,
                        default=str,
                    )
                )
            else:
                print(render_send_back(bundle), end="")
            return 1 if remaining else 0
        payload = {
            "id": row["id"],
            "status": row["status"],
            "version": row["version"],
            "occurrence": row.get("occurrence"),
            "assigned_agent": row.get("assigned_agent"),
            "claimed": row["claimed"],
            "objective": contract.get("objective"),
            "required": len(contract.get("required") or []),
        }
    except TaskLifecycleError as exc:
        print(str(exc))
        return 1
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_reconcile(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    doc = yaml.safe_load(args.contract.read_text(encoding="utf-8")) or {}
    schema = str(doc.get("schema") or "")
    if "application-contract" in schema or doc.get("surfaces"):
        app_root = args.app or Path((doc.get("surfaces") or ["."])[0])
        report = reconcile_application_contract(args.contract, app_root)
        ttl_path = ws.root / "application-graph.ttl"
        ttl_path.write_text(report["graph_ttl"], encoding="utf-8")
        json_path = ws.root / "application-graph.json"
        json_path.write_text(json.dumps(report.get("graph") or {}, indent=2, default=str), encoding="utf-8")
        report["graph_ttl_path"] = str(ttl_path)
        report["graph_json_path"] = str(json_path)
    else:
        report = reconcile_agent_contract(ws, args.contract)
    print(json.dumps(report, indent=2, default=str))
    return 1 if report["drift"] else 0


def _cmd_diff(args: argparse.Namespace) -> int:
    if getattr(args, "task", None):
        ws = _workspace(args)
        bundle = build_review(
            ws, task_id=args.task, session=getattr(args, "session", None)
        )
        if getattr(args, "fmt", "text") == "json":
            print(json.dumps(bundle, indent=2, default=str))
        else:
            print(render_review(bundle), end="")
        return 0
    if getattr(args, "base", None) and getattr(args, "head", None):
        return _cmd_authority_plan(args)
    print("diff requires --task or --base and --head")
    return 1


def _cmd_authority_plan(args: argparse.Namespace) -> int:
    try:
        added = check_authority_plan(
            args.base,
            args.head,
            environment=getattr(args, "environment", "production"),
            approved=getattr(args, "approved", False),
            approved_labels=getattr(args, "labels", ()) or (),
        )
    except AuthorityExpansionError as exc:
        print(str(exc), end="" if str(exc).endswith("\n") else "\n")
        return 1
    if added:
        print("AGENT CONTROL PLAN\nexpansion reviewed")
        print("\n".join(added))
        return 0
    print("AGENT CONTROL PLAN\nno authority expansion")
    return 0


def _actor_id(raw: str) -> str:
    text = (raw or "").strip()
    if text.startswith("agent:"):
        return text
    return make_id(Kind.AGENT, text)


def _actions_for_paths(paths: list[Path], before: dict[Path, str | None]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for path in paths:
        prev = before.get(path)
        after = path.read_text(encoding="utf-8") if path.exists() else ""
        if prev is None:
            action = "created"
        elif prev == after:
            action = "unchanged"
        else:
            action = "updated"
        rows.append((str(path), action))
    return rows


def _cmd_install(args: argparse.Namespace) -> int:
    if getattr(args, "remove", False):
        if not any(
            (
                args.claude,
                args.mcp,
                args.cursor,
                args.vscode,
                args.copilot,
                args.cline,
                args.roo,
                getattr(args, "ide", False),
            )
        ):
            args.claude = True
        return _cmd_uninstall(args)
    need_hooks = any(
        (args.claude, args.mcp, args.cursor, args.vscode, args.copilot, args.cline, args.roo)
    )
    if not need_hooks and not getattr(args, "ide", False):
        args.claude = True
        need_hooks = True
    written: list[tuple[str, str]] = []
    actor = getattr(args, "actor", DEFAULT_ACTOR)
    ws = _workspace(args)
    record_event(ws.root, "adapter_install_started")
    token_path = None
    cred_action = "unchanged"
    if need_hooks:
        try:
            token_path, cred_action = issue_if_needed(
                ws, actor, ttl=getattr(args, "ttl", None) or "8h"
            )
        except CredentialError as exc:
            print(f"outcome=deny\nreason={exc.reason}\n{exc}")
            return 1
    if args.claude:
        target = Path.home() / ".claude" if args.user else (args.dir or Path(".claude"))
        path, action = classify_write(
            target / "settings.json",
            lambda: install_claude_hook(
                target, agentd_url=args.agentd_url, actor=actor, token_file=token_path
            ),
        )
        written.append((str(path), action))
    if args.mcp:
        target = args.dir or Path(".")
        path, action = classify_write(
            target / "mcp.json",
            lambda: install_mcp_stdio(
                target, agentd_url=args.agentd_url, actor=actor, token_file=token_path
            ),
        )
        written.append((str(path), action))
    if args.cursor:
        target = Path.home() / ".cursor" if args.user else (args.dir or Path(".cursor"))
        expected = [target / "hooks.json", target / "mcp.json"]
        before = {path: path.read_text(encoding="utf-8") if path.exists() else None for path in expected}
        paths = install_cursor_hooks(
            target, agentd_url=args.agentd_url, actor=actor, token_file=token_path
        )
        written.extend(_actions_for_paths(paths, before))
    if args.vscode or args.copilot:
        if args.user:
            target = Path.home() / ".copilot"
            expected = [target / "mcp-config.json"]
        else:
            target = args.dir or Path(".vscode")
            workspace = target.parent if target.name == ".vscode" else target
            expected = [target / "mcp.json", workspace / ".mcp.json"]
        before = {path: path.read_text(encoding="utf-8") if path.exists() else None for path in expected}
        paths = install_vscode_mcp(
            target, agentd_url=args.agentd_url, actor=actor, user=args.user, token_file=token_path
        )
        written.extend(_actions_for_paths(paths, before))
    if args.cline:
        if args.user:
            target = Path.home() / ".cline" / "data" / "settings"
            path, action = classify_write(
                target / "cline_mcp_settings.json",
                lambda: install_cline_mcp(
                    target,
                    agentd_url=args.agentd_url,
                    actor=actor,
                    settings_name="cline_mcp_settings.json",
                    token_file=token_path,
                ),
            )
        else:
            target = args.dir or Path(".cline")
            path, action = classify_write(
                target / "mcp.json",
                lambda: install_cline_mcp(
                    target, agentd_url=args.agentd_url, actor=actor, token_file=token_path
                ),
            )
        written.append((str(path), action))
    if args.roo:
        target = Path.home() / ".roo" if args.user else (args.dir or Path(".roo"))
        path, action = classify_write(
            target / "mcp.json",
            lambda: install_roo_mcp(
                target, agentd_url=args.agentd_url, actor=actor, token_file=token_path
            ),
        )
        written.append((str(path), action))
    if getattr(args, "ide", False):
        target = args.dir or Path(".vscode")
        path, action = classify_write(
            target / "control-plan.json",
            lambda: install_ide_panel(target, root=str(args.root)),
        )
        written.append((str(path), action))
    for item, action in written:
        print(item)
        print(f"action={action}")
    print(f"action={combine_actions([action for _, action in written])}")
    if token_path is not None:
        print(token_path)
        print("credential=ACTIVE")
        print(f"credential_action={cred_action}")
    adapter_name = "Claude Code" if args.claude else (
        "Cursor" if args.cursor else ("MCP" if args.mcp else "adapter")
    )
    print(f"{adapter_name.upper()}")
    print(f"Hook                     INSTALLED")
    print(f"Agent                    {actor}")
    print(f"Identity                 signed_runtime")
    print(f"Credential               {'ACTIVE' if token_path else 'NONE'}")
    print(S1_SENTENCE)
    if need_hooks and not getattr(args, "no_smoke", False):
        probe = smoke_adapter(ws, actor=actor, agentd_url=args.agentd_url)
        print(render_smoke(probe, adapter=adapter_name))
        record_event(ws.root, "adapter_probe_passed" if probe.get("ok") else "adapter_install_completed")
    record_install(ws.root, kind="hook")
    record_event(ws.root, "adapter_install_completed")
    _touch_wagr(ws)
    print("next: agentctl doctor")
    print("or:   agentctl quickstart")
    return 0


def _write_runtime_token(path: Path, token: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def _cmd_runtime(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    try:
        if args.runtime_cmd == "revoke":
            dropped = ws.replay.revoke(
                jti=(args.jti or "").strip() or None,
                agent_id=_actor_id(args.actor) if args.actor else None,
            )
            print(f"revoked={len(dropped)}")
            for jti in dropped:
                print(f"jti={jti}")
            return 0
        if args.runtime_cmd == "issue":
            token = issue(
                ws.trust,
                ws.entities,
                agent_id=args.actor,
                ttl_seconds=parse_ttl(args.ttl),
                occurrence_id=args.occurrence,
                audience=args.audience,
                capabilities=args.capabilities or None,
                scope=args.scopes or None,
                replay=ws.replay,
            )
        else:
            parent = (args.parent or "").strip()
            if not parent and args.parent_file:
                parent = args.parent_file.read_text(encoding="utf-8").strip()
            if not parent:
                print("outcome=deny\nreason=missing_credential\nneed --parent or --parent-file")
                return 1
            token = attenuate(
                ws.trust,
                parent,
                agent_id=args.actor,
                occurrence_id=args.occurrence,
                ttl_seconds=parse_ttl(args.ttl) if args.ttl else None,
                capabilities=args.capabilities or None,
                scope=args.scopes or None,
                store=ws.entities,
                replay=ws.replay,
            )
        claims, _ = split_token(token)
        verify(ws.trust, token, replay=ws.replay)
    except CredentialError as exc:
        print(f"outcome=deny\nreason={exc.reason}\n{exc}")
        return 1
    path = args.out if args.out else persist_token(ws.root, args.actor, token)
    if args.out:
        _write_runtime_token(args.out, token)
    print(f"agent={claims['agent_id']}")
    print(f"jti={claims['jti']}")
    print(f"expires_at={claims['expires_at']}")
    print(f"path={path}")
    if args.show:
        print(token)
    return 0


def _cmd_ontology(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    compiled = ws.entities.to_compiled()
    if args.ontology_cmd == "validate":
        violations = validate_compiled(compiled)
        print(json.dumps({"violations": violations, "count": len(violations)}, indent=2))
        return 1 if violations else 0
    owl = ws.entities.persist_owl()
    ttl = owl.read_text(encoding="utf-8")
    if args.out:
        if args.out.resolve() != owl.resolve():
            args.out.write_text(ttl, encoding="utf-8")
        print(args.out)
    else:
        print(ttl, end="")
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    ws.entities.export_snapshot(args.out)
    print(args.out)
    return 0


def _cmd_wagr(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    if getattr(args, "wagr_cmd", None) == "export":
        payload = export_partner(ws.root)
        text = json.dumps(payload, indent=2)
        if args.out:
            args.out.write_text(text + "\n", encoding="utf-8")
            print(args.out)
        else:
            print(text)
        return 0
    payload = wagr_report(ws.root)
    print(json.dumps(payload, indent=2))
    return 0 if payload["met"] else 1


def _cmd_telemetry(args: argparse.Namespace) -> int:
    from agentctl.telemetry import disable, enable, status

    ws = _workspace(args)
    if args.telemetry_cmd == "enable":
        payload = enable(ws.root, endpoint=getattr(args, "endpoint", None))
    elif args.telemetry_cmd == "disable":
        payload = disable(ws.root)
    else:
        payload = status(ws.root)
    print(f"Telemetry:\n{payload['state']}")
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_adapter(args: argparse.Namespace) -> int:
    if args.adapter_cmd != "scaffold":
        print("unknown adapter command", file=sys.stderr)
        return 1
    try:
        payload = scaffold_adapter(Path(args.repo or Path.cwd()), args.name)
    except ScaffoldError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"action={payload['action']}")
    print(f"adapter={payload['adapter']}")
    for rel in payload["paths"]:
        print(rel)
    print(f"next: {payload['next']}")
    print("Install success is not intercept proof.")
    return 0


def _cmd_conformance(args: argparse.Namespace) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="agentctl-conformance-"))
    payload = run_conformance(tmp, adapters=getattr(args, "adapters", None))
    dest = args.out or (Path.cwd() / "reports" / "adapter-conformance")
    write_conformance(payload, dest)
    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(render_matrix(payload))
    tier1 = [row for row in payload.get("adapters") or [] if row.get("tier") == "beta-supported"]
    return 0 if all(row.get("release") in {"PASS", "PASS WITH KNOWN RESIDUALS"} for row in tier1) else 1


def _cmd_sandbox(args: argparse.Namespace) -> int:
    from agent_sandbox.backend import SandboxUnavailable
    from agent_sandbox.coverage import render_coverage
    from agent_sandbox.persist import list_instances, load_instance
    from agent_sandbox.service import destroy_sandbox, plan_sandbox, run_sandbox
    from agent_sandbox.worktree import WorktreeError

    ws = _workspace(args)
    repo = Path(getattr(args, "repo", None) or Path.cwd())
    cmd = args.sandbox_cmd
    try:
        if cmd == "coverage":
            print(render_coverage())
            return 0
        if cmd == "list":
            print(json.dumps(list_instances(ws.root), indent=2))
            return 0
        if cmd == "status":
            instance = load_instance(ws.root, args.id)
            print(
                json.dumps(
                    {"id": instance.id, "backend": instance.backend, "workspace": instance.compiled.workspace},
                    indent=2,
                )
            )
            return 0
        if cmd == "destroy":
            destroy_sandbox(repo=repo, root=ws.root, sandbox_id=getattr(args, "id", None), task=getattr(args, "task", None))
            return 0
        if cmd in {"plan", "start"}:
            payload = plan_sandbox(
                repo=repo,
                root=ws.root,
                task=args.task,
                contract=getattr(args, "contract", None),
                level=getattr(args, "level", None),
                network=bool(getattr(args, "network", False)),
                env=getattr(args, "env", None),
                backend_name=getattr(args, "backend", None),
                persist=cmd == "start",
            )
            if getattr(args, "format", "text") == "json":
                print(json.dumps({"id": payload["instance"].id, "plan": payload["plan"]}, indent=2, default=str))
            else:
                print(payload["text"])
            return 0
        command = [item for item in (getattr(args, "argv", None) or []) if item != "--"]
        if not command:
            print("sandbox run needs a command after --")
            return 2
        result = run_sandbox(
            repo=repo,
            root=ws.root,
            command=command,
            sandbox_id=getattr(args, "id", None),
            task=getattr(args, "task", "task:sandbox"),
            contract=getattr(args, "contract", None),
            level=getattr(args, "level", None),
            network=bool(getattr(args, "network", False)),
            env=getattr(args, "env", None),
            backend_name=getattr(args, "backend", None),
        )
        print(json.dumps(result, indent=2, default=str))
        return int(result.get("returncode") or 0)
    except (SandboxUnavailable, WorktreeError, FileNotFoundError) as exc:
        print(str(exc))
        return 1


def _cmd_release_check(args: argparse.Namespace) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="agentctl-release-"))
    payload = run_release_check(
        tmp,
        collect_tests=bool(getattr(args, "collect_tests", False)),
        run_corpus_now=not bool(getattr(args, "skip_corpus", False)),
        run_adapters=not bool(getattr(args, "skip_adapters", False)),
    )
    dest = getattr(args, "out", None)
    write_status(payload, dest)
    if getattr(args, "write_status", False):
        tests = (payload.get("tests") or {}).get("collected")
        sync_status_artifacts(
            extra={"corpus": payload.get("gold_corpus") or {}, "tests": tests},
            collected=tests if isinstance(tests, int) else None,
        )
    if args.format == "json":
        print(json.dumps(payload, indent=2, default=str))
    else:
        print(render_release_check(payload))
    return 0 if payload.get("ready") else 1


def _cmd_daemon(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    cmd = args.daemon_cmd
    if cmd == "install":
        info = install_daemon(ws.root)
        print(f"kind={info['kind']}")
        print(f"action={info['action']}")
        print(info["path"])
        return 0
    if cmd == "start":
        result = start_daemon()
        print("RUNNING" if result.get("ok") else "NOT STARTED")
        if result.get("error"):
            print(result["error"])
        return 0 if result.get("ok") else 1
    if cmd == "stop":
        result = stop_daemon()
        print("STOPPED" if result.get("ok") or result.get("dry") else "NOT STOPPED")
        return 0
    if cmd == "status":
        result = daemon_status()
        print(f"installed={str(result.get('installed')).lower()}")
        print(f"running={str(result.get('running')).lower()}")
        return 0
    if cmd == "logs":
        print(daemon_logs(ws.root) or "(no logs yet)")
        return 0
    if cmd == "uninstall":
        result = uninstall_daemon()
        print(f"action={result['action']}")
        return 0
    return 1


def _cmd_uninstall(args: argparse.Namespace) -> int:
    all_of = bool(getattr(args, "all", False))
    actions: list[str] = []
    if all_of or getattr(args, "claude", False):
        target = Path.home() / ".claude" if getattr(args, "user", False) else (getattr(args, "dir", None) or Path(".claude"))
        actions.append(f"claude={uninstall_claude_hook(target)}")
    if all_of or getattr(args, "cursor", False):
        target = Path.home() / ".cursor" if getattr(args, "user", False) else (getattr(args, "dir", None) or Path(".cursor"))
        actions.append(f"cursor={uninstall_cursor_hooks(target)}")
    if all_of or getattr(args, "mcp", False):
        actions.append(f"mcp={uninstall_mcp_stdio(getattr(args, 'dir', None) or Path('.'))}")
    if all_of or getattr(args, "ide", False):
        actions.append(f"ide={uninstall_ide_panel(getattr(args, 'dir', None) or Path('.vscode'))}")
    if all_of or getattr(args, "daemon", False):
        actions.append(f"daemon={uninstall_daemon().get('action')}")
    if not actions:
        print("usage: agentctl uninstall --claude|--cursor|--mcp|--ide|--daemon|--all")
        return 1
    for row in actions:
        print(row)
    return 0


def _cmd_quickstart(args: argparse.Namespace) -> int:
    print(QUICKSTART_STORY)
    record_event(_workspace(args).root, "first_proof")
    return 0


def _cmd_debug(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    ref = args.ref
    if ref.startswith("occurrence:"):
        print(json.dumps(lineage(ws.provenance_path, ref, records=ws.records), indent=2))
        return 0
    if ref.startswith("task:"):
        if args.contract and getattr(args, "app", None):
            outcome = collect_from_app(args.app, contract_path=args.contract)
            print(
                format_task_debug(
                    task=outcome.get("task") or ref,
                    agent=args.agent,
                    authority="PASS",
                    changed=args.changed,
                    outcome=outcome,
                ),
                end="",
            )
            return 0 if outcome["result"] == "PASS" else 1
        if args.contract and args.evidence:
            outcome = verify_contract_file(args.contract, args.evidence)
            print(
                format_task_debug(
                    task=outcome.get("task") or ref,
                    agent=args.agent,
                    authority="PASS",
                    changed=args.changed,
                    outcome=outcome,
                ),
                end="",
            )
            return 0 if outcome["result"] == "PASS" else 1
        matched = [row for row in load_events(ws.provenance_path) if row.get("task") == ref]
        print(json.dumps(matched, indent=2))
        return 0
    if ref.startswith("finding:"):
        found = ws.records.get_finding(ref.removeprefix("finding:")) or ws.records.get_finding(ref)
        if found is None:
            print(json.dumps({"finding": ref, "epistemic": "UNKNOWN"}, indent=2))
            return 1
        found["probable_divergence"] = probable_divergence(findings=[found])
        print(json.dumps(found, indent=2))
        return 0
    print(f"unknown debug ref: {ref}")
    return 1


def _cmd_trace(args: argparse.Namespace) -> int:
    ws = _workspace(args)
    print(json.dumps(lineage(ws.provenance_path, args.occurrence, records=ws.records), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
