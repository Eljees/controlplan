"""User-level agentd service. Local loopback only. Not a hosted daemon."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

LABEL = "io.agentcontrol.agentd"
DEFAULT_URL = "http://127.0.0.1:8745"


def _dry() -> bool:
    return os.environ.get("AGENTCTL_DAEMON_DRY", "").lower() in {"1", "true", "yes"}


def _home() -> Path:
    override = os.environ.get("AGENTCTL_DAEMON_HOME")
    if override:
        return Path(override)
    return Path.home()


def plist_path(home: Path | None = None) -> Path:
    return (home or _home()) / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def systemd_path(home: Path | None = None) -> Path:
    return (home or _home()) / ".config" / "systemd" / "user" / "agentd.service"


def render_plist(*, workspace: Path, python: str, label: str = LABEL) -> str:
    logs = workspace / "logs"
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{python}</string>
    <string>-m</string>
    <string>agentd</string>
    <string>serve</string>
    <string>--root</string>
    <string>{workspace}</string>
    <string>--host</string>
    <string>127.0.0.1</string>
    <string>--port</string>
    <string>8745</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{logs / "agentd.log"}</string>
  <key>StandardErrorPath</key>
  <string>{logs / "agentd.err"}</string>
</dict>
</plist>
"""


def render_systemd(*, workspace: Path, python: str) -> str:
    return f"""[Unit]
Description=agentd local control plane (loopback 8745)
After=default.target

[Service]
Type=simple
ExecStart={python} -m agentd serve --root {workspace} --host 127.0.0.1 --port 8745
Restart=on-failure

[Install]
WantedBy=default.target
"""


def _write(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    before = path.read_text(encoding="utf-8") if path.exists() else None
    if before == text:
        return "unchanged"
    path.write_text(text, encoding="utf-8")
    return "created" if before is None else "updated"


def install(
    workspace: Path,
    *,
    home: Path | None = None,
    python: str | None = None,
) -> dict[str, Any]:
    home = home or _home()
    python = python or sys.executable
    workspace = Path(workspace).resolve()
    if _dry() and os.environ.get("AGENTCTL_DAEMON_HOME") is None and home == Path.home():
        kind = "launchd" if sys.platform == "darwin" else "systemd-user"
        return {
            "action": "dry",
            "kind": kind,
            "path": str(plist_path(home) if sys.platform == "darwin" else systemd_path(home)),
            "workspace": str(workspace),
        }
    (workspace / "logs").mkdir(parents=True, exist_ok=True)
    if sys.platform == "darwin":
        path = plist_path(home)
        action = _write(path, render_plist(workspace=workspace, python=python))
        kind = "launchd"
    else:
        path = systemd_path(home)
        action = _write(path, render_systemd(workspace=workspace, python=python))
        kind = "systemd-user"
    return {"action": action, "kind": kind, "path": str(path), "workspace": str(workspace)}


def uninstall(*, home: Path | None = None) -> dict[str, Any]:
    home = home or _home()
    removed: list[str] = []
    for path in (plist_path(home), systemd_path(home)):
        if path.exists():
            path.unlink()
            removed.append(str(path))
    return {"action": "removed" if removed else "unchanged", "removed": removed}


def _run(argv: list[str]) -> dict[str, Any]:
    if _dry():
        return {"ok": True, "dry": True, "argv": argv, "returncode": 0}
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": str(exc), "argv": argv}
    return {
        "ok": completed.returncode == 0,
        "returncode": completed.returncode,
        "stdout": (completed.stdout or "").strip(),
        "stderr": (completed.stderr or "").strip(),
        "argv": argv,
    }


def start(*, home: Path | None = None) -> dict[str, Any]:
    home = home or _home()
    if sys.platform == "darwin":
        path = plist_path(home)
        if not path.exists():
            return {"ok": False, "error": "daemon not installed; run agentctl daemon install"}
        uid = os.getuid()
        return _run(["launchctl", "bootstrap", f"gui/{uid}", str(path)])
    if shutil.which("systemctl") is None:
        return {"ok": False, "error": "systemctl not found"}
    _run(["systemctl", "--user", "daemon-reload"])
    return _run(["systemctl", "--user", "enable", "--now", "agentd.service"])


def stop(*, home: Path | None = None) -> dict[str, Any]:
    home = home or _home()
    if sys.platform == "darwin":
        return _run(["launchctl", "bootout", f"gui/{os.getuid()}", LABEL])
    return _run(["systemctl", "--user", "stop", "agentd.service"])


def status(*, home: Path | None = None) -> dict[str, Any]:
    home = home or _home()
    installed = plist_path(home).exists() or systemd_path(home).exists()
    if sys.platform == "darwin":
        probe = _run(["launchctl", "print", f"gui/{os.getuid()}/{LABEL}"])
    elif shutil.which("systemctl"):
        probe = _run(["systemctl", "--user", "is-active", "agentd.service"])
    else:
        probe = {"ok": False, "error": "no user-service backend"}
    return {"installed": installed, "running": bool(probe.get("ok")), **probe}


def logs(workspace: Path, *, lines: int = 40) -> str:
    path = Path(workspace) / "logs" / "agentd.log"
    if not path.exists():
        err = Path(workspace) / "logs" / "agentd.err"
        path = err if err.exists() else path
    if not path.exists():
        return ""
    text = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(text[-lines:])
