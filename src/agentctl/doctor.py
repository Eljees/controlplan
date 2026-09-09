"""``agentctl doctor``: does the install actually work end to end?

Beyond the workspace integrity checks (entities, key, chain) this answers the
questions a new user hits first:

* is ``agentctl``/``agentd`` on PATH, and if not, which directory to add;
* is a sidecar reachable at the configured URL and does its ``/health`` pass;
* is a Claude Code / Cursor / Copilot / Cline / Roo hook or MCP config installed, and does the interpreter it
  names exist and import the adapter without loading the kernel;
* how long does the hook adapter take to import (the floor on tool-call latency).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import sysconfig
import time
from collections.abc import Iterable
from typing import Any

from agentctl.install import DEFAULT_AGENTD
from agentd.client import health_remote
from control_kernel.ids import Kind
from control_kernel.trust import TrustIntegrityError
from control_kernel.workspace import Workspace

# Top-level packages that hooks must not import. ``agentd`` itself is not
# heavy — hooks import ``agentd.client`` (stdlib HTTP). Only these runtime
# modules count.
HEAVY_PACKAGES = frozenset(
    {"pydantic", "cryptography", "control_kernel", "yaml", "rdflib", "owlrl", "pyshacl"}
)
HEAVY_MODULES = frozenset({"agentd.runtime", "agentd.server", "agentd.shell_inspect"})
ADAPTER_IMPORT_BUDGET_S = 1.5  # above bare interpreter start-up


def _heavy_imports(module_names: Iterable[str]) -> list[str]:
    return sorted(
        name
        for name in module_names
        if name.split(".", 1)[0] in HEAVY_PACKAGES or name in HEAVY_MODULES
    )


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    severity: str = "error"  # error | warn | info


@dataclass
class DoctorReport:
    checks: list[Check] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)

    @property
    def errors(self) -> list[Check]:
        return [c for c in self.checks if not c.ok and c.severity == "error"]

    @property
    def warnings(self) -> list[Check]:
        return [c for c in self.checks if not c.ok and c.severity == "warn"]

    def add(self, name: str, ok: bool, detail: str, *, severity: str = "error") -> None:
        self.checks.append(Check(name=name, ok=ok, detail=detail, severity=severity))

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": not self.errors,
            "checks": [c.__dict__ for c in self.checks],
            "facts": self.facts,
        }


def run_doctor(
    ws: Workspace,
    *,
    agentd_url: str = DEFAULT_AGENTD,
    hook_dirs: list[Path] | None = None,
    probe_sidecar: bool = True,
    measure_import: bool = True,
) -> DoctorReport:
    report = DoctorReport()
    _check_workspace(ws, report)
    _check_path(report)
    if probe_sidecar:
        _check_sidecar(agentd_url, report)
    _check_hooks(hook_dirs or _default_hook_dirs(), report, measure_import=measure_import)
    _check_journey(ws, report)
    return report


def _check_journey(ws: Workspace, report: DoctorReport) -> None:
    """Tell a new developer the next command in the v0.1 beta journey."""
    grants = False
    try:
        grants = bool(ws.entities.by_kind(Kind.AUTHORIZATION))
    except Exception:
        grants = False
    hook_ok = any(c.name == "hook interpreter" and c.ok for c in report.checks)
    sidecar_ok = any(c.name == "sidecar reachable" and c.ok for c in report.checks)
    skipped_sidecar = not any(c.name == "sidecar reachable" for c in report.checks)
    checks_run = ws.records.decision_count() > 0
    verified = bool(ws.records.list_task_outcomes())
    if not grants:
        nxt = "agentctl init --demo"
        reason = "no grants yet; every tool call will be denied"
    elif not hook_ok:
        nxt = "agentctl install --claude"
        reason = "no editor hook; tool calls are not gated"
    elif not skipped_sidecar and not sidecar_ok:
        nxt = "agentctl daemon start"
        reason = "sidecar is down; hooks fail closed"
    elif not checks_run:
        nxt = "agentctl check --actor agent:coder --tool read_file --occurrence session:first"
        reason = "no authorize() decision recorded yet"
    elif not verified:
        nxt = "agentctl verify --contract contracts/task.yaml --no-audit"
        reason = "no TaskContract has been verified"
    else:
        nxt = ""
        reason = "init, check, and verify have run"
    report.facts["journey"] = {
        "next": nxt,
        "reason": reason,
        "grants": grants,
        "hook": hook_ok,
        "sidecar": sidecar_ok or skipped_sidecar,
        "check": checks_run,
        "verify": verified,
    }
    report.add(
        "beta journey",
        True,
        f"next: {nxt}" if nxt else reason,
        severity="info",
    )


def _check_workspace(ws: Workspace, report: DoctorReport) -> None:
    entities = ws.root / "entities.sqlite"
    report.add("entities store", entities.exists(), str(entities) if entities.exists() else "entities.sqlite missing")
    key = ws.trust.keys_dir / "ed25519.pem"
    if key.exists():
        readable = os.access(key, os.R_OK)
        mode = oct(key.stat().st_mode & 0o777)
        report.add("signing key", readable, f"{key} mode={mode}")
        if mode not in {"0o600", "0o400"}:
            report.add("signing key permissions", False, f"{key} is {mode}; expected 0600", severity="warn")
    else:
        report.add("signing key", False, "signing key missing")
    try:
        ws.trust.verify()
        report.add("trust chain", True, f"seq={ws.trust.seq()} kid={ws.trust.kid}")
    except TrustIntegrityError as exc:
        report.add("trust chain", False, f"trust log: {exc}")
    try:
        agents = ws.entities.by_kind(Kind.AGENT)
        grants = ws.entities.by_kind(Kind.AUTHORIZATION)
        report.add("entities readable", True, f"agents={len(agents)} grants={len(grants)}")
        if not grants:
            report.add("grants present", False, "no authorizations; every tool call will be denied", severity="warn")
    except Exception as exc:  # CorruptStoreError or sqlite failure
        report.add("entities readable", False, f"entities: {exc}")
    report.facts.update({"root": str(ws.root), "kid": ws.trust.kid, "seq": ws.trust.seq()})


def _check_path(report: DoctorReport) -> None:
    scripts_dir = Path(sysconfig.get_path("scripts") or "")
    user_scripts = Path(sysconfig.get_path("scripts", f"{os.name}_user") or "")
    on_path = {p for p in os.environ.get("PATH", "").split(os.pathsep) if p}
    found = shutil.which("agentctl")
    report.facts["agentctl_on_path"] = found
    report.facts["python"] = sys.executable
    if found:
        report.add("agentctl on PATH", True, found, severity="warn")
    else:
        hint = scripts_dir if (scripts_dir / "agentctl").exists() else user_scripts
        if str(hint) in on_path or not hint or not hint.exists():
            detail = f"agentctl not on PATH; run `{sys.executable} -m agentctl` or reinstall with pip"
        else:
            detail = f"agentctl not on PATH; add {hint} to PATH (export PATH=\"{hint}:$PATH\")"
        report.add("agentctl on PATH", False, detail, severity="warn")
    if shutil.which("agentd") is None:
        report.add("agentd on PATH", False, f"agentd not on PATH; run `{sys.executable} -m agentd serve`", severity="warn")
    else:
        report.add("agentd on PATH", True, str(shutil.which("agentd")), severity="warn")


def _check_sidecar(agentd_url: str, report: DoctorReport) -> None:
    started = time.perf_counter()
    health = health_remote(agentd_url, timeout=1.5)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    report.facts["sidecar"] = {"url": agentd_url, **health, "latency_ms": elapsed_ms}
    if health.get("ok"):
        report.add("sidecar reachable", True, f"{agentd_url} kid={health.get('kid')} {elapsed_ms}ms", severity="warn")
        if health.get("status") == "STALE":
            report.add(
                "runtime policy",
                False,
                f"desired={health.get('desired_policy_version')} "
                f"runtime={health.get('runtime_policy_version')} STALE; run `agentctl sync`",
                severity="warn",
            )
        elif health.get("desired_policy_version") is not None:
            report.add(
                "runtime policy",
                True,
                f"desired={health.get('desired_policy_version')} "
                f"runtime={health.get('runtime_policy_version')} {health.get('status')}",
                severity="info",
            )
    else:
        report.add(
            "sidecar reachable",
            False,
            f"{agentd_url}: {health.get('reason') or health.get('error') or 'not ok'}; "
            f"start it with `{sys.executable} -m agentd serve`",
            severity="warn",
        )


def _default_hook_dirs() -> list[Path]:
    return [
        Path(".claude"),
        Path.home() / ".claude",
        Path(".cursor"),
        Path.home() / ".cursor",
        Path(".vscode"),
        Path(".roo"),
        Path.home() / ".roo",
        Path(".cline"),
        Path.home() / ".cline",
        Path.home() / ".cline" / "data" / "settings",
        Path.home() / ".copilot",
        Path("."),
        Path(".github"),
    ]


_MCP_FILENAMES = (
    "mcp.json",
    ".mcp.json",
    "mcp-config.json",
    "cline_mcp_settings.json",
    "cline_mcp_servers.json",
)


def _check_hooks(hook_dirs: list[Path], report: DoctorReport, *, measure_import: bool) -> None:
    commands: list[tuple[str, str]] = []
    for directory in hook_dirs:
        settings = directory / "settings.json"
        if settings.exists():
            for command in _hook_commands(settings):
                commands.append((str(settings), command))
        cursor_hooks = directory / "hooks.json"
        if cursor_hooks.exists():
            for command in _cursor_hook_commands(cursor_hooks):
                commands.append((str(cursor_hooks), command))
        for name in _MCP_FILENAMES:
            mcp = directory / name
            if mcp.exists():
                for command in _mcp_commands(mcp):
                    commands.append((str(mcp), command))
    if not commands:
        report.add(
            "agent hook installed",
            False,
            "no Claude Code / Cursor / Copilot / Cline / Roo hook or MCP config found; "
            "run `agentctl install --cursor` or `--vscode --copilot` or `--claude --mcp` or `--cline` or `--roo`",
            severity="warn",
        )
        return
    report.facts["hooks"] = [{"source": src, "command": cmd} for src, cmd in commands]
    checked: set[tuple[str, str]] = set()
    measured = False
    for source, command in commands:
        interpreter, module = _interpreter_and_module(command)
        if interpreter is None:
            report.add("hook command", False, f"{source}: cannot parse `{command}`", severity="warn")
            continue
        resolved = shutil.which(interpreter) if not os.path.isabs(interpreter) else interpreter
        if resolved is None or not Path(resolved).exists():
            report.add("hook interpreter", False, f"{source}: `{interpreter}` not found; reinstall with `agentctl install`")
            continue
        report.add("hook interpreter", True, f"{source}: {resolved}", severity="warn")
        if not module:
            continue
        key = (resolved, module)
        if key in checked:
            continue
        checked.add(key)
        _check_adapter_import(
            resolved,
            module,
            report,
            measure=measure_import and not measured,
        )
        measured = measured or measure_import


def _hook_commands(settings: Path) -> list[str]:
    try:
        doc = json.loads(settings.read_text(encoding="utf-8")) or {}
    except (OSError, json.JSONDecodeError):
        return []
    out: list[str] = []
    hooks = doc.get("hooks") or {}
    for entries in hooks.values() if isinstance(hooks, dict) else []:
        for entry in entries or []:
            if not isinstance(entry, dict):
                continue
            nested = entry.get("hooks")
            if isinstance(nested, list):
                for hook in nested:
                    command = hook.get("command") if isinstance(hook, dict) else None
                    if isinstance(command, str) and "adapters." in command:
                        out.append(command)
            command = entry.get("command")
            if isinstance(command, str) and "adapters." in command:
                out.append(command)
    return out


def _cursor_hook_commands(hooks_path: Path) -> list[str]:
    try:
        doc = json.loads(hooks_path.read_text(encoding="utf-8")) or {}
    except (OSError, json.JSONDecodeError):
        return []
    out: list[str] = []
    for entries in (doc.get("hooks") or {}).values():
        for entry in entries or []:
            command = entry.get("command") if isinstance(entry, dict) else None
            if isinstance(command, str) and "adapters." in command:
                out.append(command)
    return out


def _mcp_commands(mcp: Path) -> list[str]:
    try:
        doc = json.loads(mcp.read_text(encoding="utf-8")) or {}
    except (OSError, json.JSONDecodeError):
        return []
    out: list[str] = []
    servers: dict = {}
    for key in ("mcpServers", "servers"):
        block = doc.get(key)
        if isinstance(block, dict):
            servers.update(block)
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        command = server.get("command")
        args = server.get("args") or []
        if isinstance(command, str) and any("adapters." in str(a) for a in args):
            out.append(shlex.join([command, *[str(a) for a in args]]))
    return out


def _interpreter_and_module(command: str) -> tuple[str | None, str | None]:
    try:
        parts = shlex.split(command)
    except ValueError:
        return None, None
    parts = [p for p in parts if "=" not in p or p.startswith("-")]  # drop VAR=value prefixes
    if not parts:
        return None, None
    interpreter = parts[0]
    module = None
    if "-m" in parts:
        index = parts.index("-m")
        if index + 1 < len(parts):
            module = parts[index + 1]
    return interpreter, module


def _check_adapter_import(interpreter: str, module: str, report: DoctorReport, *, measure: bool) -> None:
    probe = (
        "import json, sys, time\n"
        "t0 = time.perf_counter()\n"
        f"import importlib; importlib.import_module({module!r})\n"
        "elapsed = time.perf_counter() - t0\n"
        "print(json.dumps({'elapsed': elapsed, 'modules': list(sys.modules)}))\n"
    )
    env = dict(os.environ)
    src_root = Path(__file__).resolve().parents[1]
    repo_root = src_root.parent
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(src_root), str(repo_root), env.get("PYTHONPATH", "")]))
    try:
        started = time.perf_counter()
        completed = subprocess.run(
            [interpreter, "-c", probe],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
            check=False,
        )
        wall = time.perf_counter() - started
    except (OSError, subprocess.TimeoutExpired) as exc:
        report.add("adapter import", False, f"{interpreter} -m {module}: {exc}")
        return
    if completed.returncode != 0:
        tail = (completed.stderr or completed.stdout).strip().splitlines()[-1:] or ["import failed"]
        report.add("adapter import", False, f"{interpreter} cannot import {module}: {tail[0]}")
        return
    try:
        payload = json.loads(completed.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        report.add("adapter import", False, f"{interpreter}: unreadable probe output")
        return
    heavy = _heavy_imports(payload.get("modules") or payload.get("heavy") or [])
    elapsed = float(payload.get("elapsed") or 0.0)
    report.facts["adapter_import"] = {"module": module, "elapsed_s": round(elapsed, 3), "process_s": round(wall, 3), "heavy": heavy}
    report.add(
        "adapter stays stdlib-only",
        not heavy,
        (
            f"{module} loaded {len(heavy)} kernel/third-party module(s): {', '.join(heavy)}"
            if heavy
            else f"{module} imports only the standard library"
        ),
    )
    if measure:
        report.add(
            "adapter import latency",
            elapsed <= ADAPTER_IMPORT_BUDGET_S,
            f"{module} import {elapsed * 1000:.0f}ms (process {wall * 1000:.0f}ms; budget {ADAPTER_IMPORT_BUDGET_S * 1000:.0f}ms above interpreter start)",
            severity="warn",
        )


def repair_doctor(
    ws: Workspace,
    report: DoctorReport,
    *,
    agentd_url: str = DEFAULT_AGENTD,
    apply: bool = True,
) -> dict[str, Any]:
    """Repair agentd-down, expired credential, and stale policy. Does not rewrite hooks unless missing."""
    from agentctl.daemon import install as install_daemon, start as start_daemon
    from agentctl.onboard import issue_if_needed
    from agentd.client import sync_remote

    planned: list[str] = []
    applied: list[str] = []
    sidecar_ok = any(c.name == "sidecar reachable" and c.ok for c in report.checks)
    if not sidecar_ok and any(c.name == "sidecar reachable" for c in report.checks):
        planned.append("start agentd")
        if apply:
            install_daemon(ws.root)
            start_daemon()
            applied.append("start agentd")
    stale = any(c.name == "runtime policy" and not c.ok for c in report.checks)
    if stale:
        planned.append("sync policy")
        if apply:
            sync_remote(agentd_url)
            applied.append("sync policy")
    from control_kernel.credential import CredentialError, load_token, verify

    needs_cred = True
    creds = ws.root / "credentials"
    if creds.exists():
        for path in creds.iterdir():
            if path.name.startswith(".") or path.name == "replay.json" or not path.is_file():
                continue
            try:
                claims = verify(ws.trust, load_token(path), replay=ws.replay)
                if claims.get("agent_id") != "agent:coder":
                    continue
                needs_cred = False
                break
            except (CredentialError, OSError):
                continue
    if needs_cred:
        planned.append("issue replacement credential")
        if apply:
            try:
                issue_if_needed(ws, "agent:coder")
                applied.append("issue replacement credential")
            except Exception:
                pass
    return {"planned": planned, "applied": applied, "ok": not planned or bool(applied)}
