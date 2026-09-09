"""Stdlib-only client for a running agentd sidecar.

Hook adapters import this module and nothing else from the kernel. Importing
``agentd.client`` must never load pydantic, cryptography, or the entity store:
every Claude Code / MCP tool call spawns a fresh interpreter that imports the
adapter, so the import cost of this module is the floor on hook latency.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 8745
DEFAULT_URL = f"http://{DEFAULT_BIND}:{DEFAULT_PORT}"


def _read_actor_token(payload: dict[str, Any]) -> str | None:
    """Opaque credential from payload, AGENTD_TOKEN, or AGENTD_TOKEN_FILE.

    Stdlib only: hooks must not import cryptography to present a token.
    """
    raw = payload.get("actor_token") or payload.get("credential")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    env = os.environ.get("AGENTD_TOKEN")
    if env and env.strip():
        return env.strip()
    path = os.environ.get("AGENTD_TOKEN_FILE")
    if path:
        try:
            text = Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            return None
        return text or None
    return None


def intercept_remote(base_url: str, payload: dict[str, Any], *, timeout: float = 5.0) -> dict[str, Any]:
    """Call a running agentd. Fail closed if the sidecar is unreachable."""
    url = base_url.rstrip("/") + "/v1/intercept"
    headers = {"Content-Type": "application/json"}
    token = _read_actor_token(payload)
    body = dict(payload)
    body.pop("actor_token", None)
    body.pop("credential", None)
    if token:
        headers["X-Agentd-Token"] = token
    request = Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8") if exc.fp else ""
        try:
            parsed = json.loads(body)
            parsed.setdefault("outcome", "deny")
            parsed.setdefault("allowed", False)
            parsed.setdefault("permissionDecision", "deny")
            return parsed
        except json.JSONDecodeError:
            return {
                "outcome": "deny",
                "allowed": False,
                "executed": False,
                "permissionDecision": "deny",
                "reason": f"agentd_http_{exc.code}",
            }
    except (URLError, TimeoutError, ConnectionError, OSError) as exc:
        return {
            "outcome": "deny",
            "allowed": False,
            "executed": False,
            "permissionDecision": "deny",
            "reason": f"agentd_unreachable:{exc}",
        }


def policy_remote(base_url: str, *, timeout: float = 2.0) -> dict[str, Any]:
    """GET /v1/policy. Desired vs runtime policy version."""
    return _get_json(base_url.rstrip("/") + "/v1/policy", timeout=timeout)


def sync_remote(base_url: str, *, timeout: float = 5.0) -> dict[str, Any]:
    """POST /v1/sync. Sidecar reloads desired policy-state."""
    url = base_url.rstrip("/") + "/v1/sync"
    request = Request(url, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raw = exc.read().decode("utf-8") if exc.fp else ""
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {}
        parsed.setdefault("status", "UNREACHABLE")
        parsed.setdefault("reason", f"agentd_http_{exc.code}")
        return parsed
    except (URLError, TimeoutError, ConnectionError, OSError) as exc:
        return {"status": "UNREACHABLE", "reason": f"agentd_unreachable:{exc}"}


def _get_json(url: str, timeout: float) -> dict[str, Any]:
    try:
        with urlopen(Request(url, method="GET"), timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
            return body if isinstance(body, dict) else {"ok": False, "reason": "invalid_json"}
    except HTTPError as exc:
        raw = exc.read().decode("utf-8") if exc.fp else ""
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {}
        parsed.setdefault("ok", False)
        parsed.setdefault("reason", f"agentd_http_{exc.code}")
        return parsed
    except (URLError, TimeoutError, ConnectionError, OSError) as exc:
        return {"ok": False, "reason": f"agentd_unreachable:{exc}"}


def health_remote(base_url: str, *, timeout: float = 2.0) -> dict[str, Any]:
    """GET /health. Returns ``{"ok": False, "reason": ...}`` when unreachable."""
    url = base_url.rstrip("/") + "/health"
    try:
        with urlopen(Request(url, method="GET"), timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
            body.setdefault("ok", True)
            return body
    except HTTPError as exc:
        raw = exc.read().decode("utf-8") if exc.fp else ""
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {}
        parsed.setdefault("ok", False)
        parsed.setdefault("reason", f"agentd_http_{exc.code}")
        return parsed
    except (URLError, TimeoutError, ConnectionError, OSError) as exc:
        return {"ok": False, "reason": f"agentd_unreachable:{exc}"}


def hunk_remote(
    base_url: str,
    path: str,
    *,
    occurrence: str | None = None,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """GET /v1/hunk. Observer annotation for Cursor Apply. Never authorizes.

    Fail open: if the sidecar is down, return ``ok=False``.
    """
    query = {"path": path}
    if occurrence:
        query["occurrence"] = occurrence
    url = base_url.rstrip("/") + "/v1/hunk?" + urlencode(query)
    body = _get_json(url, timeout=timeout)
    if "ok" not in body:
        body["ok"] = "path" in body or "action" in body
    return body


def report_events_remote(base_url: str, payload: dict[str, Any], *, timeout: float = 5.0) -> dict[str, Any]:
    """POST /v1/events. Best-effort post-action telemetry. Never authorizes.

    Fail open: if the sidecar is down, return ``ok=False``. Callers must not
    fail the tool.
    """
    url = base_url.rstrip("/") + "/v1/events"
    headers = {"Content-Type": "application/json"}
    token = _read_actor_token(payload)
    body = dict(payload)
    body.pop("actor_token", None)
    body.pop("credential", None)
    if token:
        headers["X-Agentd-Token"] = token
    request = Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            parsed = json.loads(response.read().decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {"ok": False}
    except HTTPError as exc:
        raw = exc.read().decode("utf-8") if exc.fp else ""
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {}
        parsed.setdefault("ok", False)
        parsed.setdefault("reason", f"agentd_http_{exc.code}")
        return parsed
    except (URLError, TimeoutError, ConnectionError, OSError) as exc:
        return {"ok": False, "reason": f"agentd_unreachable:{exc}"}
