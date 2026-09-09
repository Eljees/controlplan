from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from agentctl.audit import audit_tree
from agentctl.verify import load_task_contract, verify_task

HTTP_PROBE_BASIS = (
    "HTTP probe of the vibe-app JSON surface: /signup /login /reset/request /reset/apply "
    "/session/{sid} /admin and a test-only /advance clock endpoint"
)


def serve_app(app: Any, *, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """JSON HTTP surface over a VibeApp-like object so verify can probe the network."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def _send(self, code: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")

        def do_GET(self) -> None:
            path = self.path.rstrip("/")
            if path == "/health":
                self._send(200, {"ok": True})
                return
            if path.startswith("/session/"):
                sid = path.split("/", 2)[-1]
                self._send(200, {"valid": bool(app.session_valid(sid))})
                return
            if path == "/admin":
                self._send(200, app.admin_dashboard() if hasattr(app, "admin_dashboard") else {})
                return
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            path = self.path.rstrip("/")
            payload = self._body()
            try:
                if path == "/signup":
                    app.signup(payload["email"], payload["password"])
                    self._send(200, {"ok": True})
                    return
                if path == "/login":
                    sid = app.login(payload["email"], payload["password"])
                    self._send(200, {"session": sid})
                    return
                if path == "/reset/request":
                    token = app.request_reset(payload["email"])
                    self._send(200, {"token": token, "inbox": getattr(app, "inbox", [])})
                    return
                if path == "/reset/apply":
                    app.apply_reset(payload["token"], payload["password"])
                    self._send(200, {"ok": True})
                    return
                if path == "/advance":
                    app.advance_minutes(int(payload["minutes"]))
                    self._send(200, {"ok": True})
                    return
                if path == "/suspend":
                    app.suspend(payload["email"])
                    self._send(200, {"ok": True})
                    return
                if path == "/verify-email":
                    app.verify_email(payload["email"], payload.get("code") or "code")
                    self._send(200, {"ok": True})
                    return
            except Exception as exc:
                self._send(400, {"error": str(exc)})
                return
            self._send(404, {"error": "not found"})

    return ThreadingHTTPServer((host, port), Handler)


def _request(base: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    url = base.rstrip("/") + path
    if payload is None:
        request = Request(url, method="GET")
    else:
        request = Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
    try:
        with urlopen(request, timeout=5) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise URLError(exc.read().decode("utf-8") if exc.fp else str(exc)) from exc


def _post(base: str, path: str, payload: dict[str, Any]) -> dict[str, Any]:
    return _request(base, path, payload)


def _get(base: str, path: str) -> dict[str, Any]:
    return _request(base, path)


def probe_password_reset_http(base_url: str) -> dict[str, bool | None]:
    evidence: dict[str, bool | None] = {}

    requested = _post(base_url, "/signup", {"email": "req@example.com", "password": "oldpass"})
    del requested
    requested = _post(base_url, "/reset/request", {"email": "req@example.com"})
    evidence["reset request exists"] = bool(requested.get("token"))
    evidence["reset email sent"] = bool(requested.get("inbox"))

    email = "change@example.com"
    _post(base_url, "/signup", {"email": email, "password": "oldpass"})
    logged = _post(base_url, "/login", {"email": email, "password": "oldpass"})
    sid = logged.get("session")
    token = _post(base_url, "/reset/request", {"email": email}).get("token")
    try:
        _post(base_url, "/reset/apply", {"token": token, "password": "newpass"})
        evidence["password can change"] = True
    except URLError:
        evidence["password can change"] = False
    try:
        _post(base_url, "/login", {"email": email, "password": "oldpass"})
        evidence["old password fails"] = False
    except URLError:
        evidence["old password fails"] = True
    valid = _get(base_url, f"/session/{sid}") if sid else {"valid": False}
    evidence["existing sessions revoked"] = not valid.get("valid")

    email = "reuse@example.com"
    _post(base_url, "/signup", {"email": email, "password": "oldpass"})
    token = _post(base_url, "/reset/request", {"email": email}).get("token")
    _post(base_url, "/reset/apply", {"token": token, "password": "n1"})
    try:
        _post(base_url, "/reset/apply", {"token": token, "password": "n2"})
        evidence["token single-use"] = False
    except URLError:
        evidence["token single-use"] = True

    email = "exp@example.com"
    _post(base_url, "/signup", {"email": email, "password": "oldpass"})
    token = _post(base_url, "/reset/request", {"email": email}).get("token")
    _post(base_url, "/advance", {"minutes": 31})
    try:
        _post(base_url, "/reset/apply", {"token": token, "password": "later"})
        evidence["token expiry <= 30 minutes"] = False
    except URLError:
        evidence["token expiry <= 30 minutes"] = True

    _post(base_url, "/signup", {"email": "leak@example.com", "password": "oldpass"})
    _post(base_url, "/reset/request", {"email": "leak@example.com"})
    dashboard = _get(base_url, "/admin")
    evidence["expose reset tokens"] = bool(dashboard.get("tokens"))
    return evidence


def collect_from_http(
    base_url: str,
    *,
    contract_path: str | Path | None = None,
    app_root: str | Path | None = None,
) -> dict[str, Any]:
    evidence = probe_password_reset_http(base_url)
    findings = audit_tree(app_root) if app_root else []
    if contract_path is not None:
        contract = load_task_contract(contract_path)
        outcome = verify_task(
            contract["required"],
            evidence,
            forbidden=contract["forbidden"],
        )
        outcome["task"] = contract["id"]
        outcome["evidence"] = evidence
        outcome["findings"] = findings
        outcome["collectors"] = ["http-probe", "ast"]
        outcome["fixture"] = "vibe-app-http"
        outcome["collector_basis"] = HTTP_PROBE_BASIS
        return outcome
    return {
        "evidence": evidence,
        "findings": findings,
        "collectors": ["http-probe"],
        "fixture": "vibe-app-http",
        "collector_basis": HTTP_PROBE_BASIS,
    }
