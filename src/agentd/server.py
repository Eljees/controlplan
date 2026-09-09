from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from typing import Any
from urllib.parse import parse_qs, urlparse

from agentd.client import DEFAULT_BIND, DEFAULT_PORT, intercept_remote
from agentd.runtime import (
    AgentRuntime,
    handle_claude_code_pre_tool_use,
    handle_cursor_hook,
    handle_mcp_tool_call,
)
from control_kernel.constraints import ConstraintError
from control_kernel.credential import CredentialError
from control_kernel.runtime_identity import LocalDecisionAuthenticator, RuntimeRequest
from control_kernel.entities import GrantLifecycleError
from control_kernel.trust import TrustIntegrityError
from control_kernel.workspace import Workspace

__all__ = [
    "DEFAULT_BIND",
    "DEFAULT_PORT",
    "InterceptHandler",
    "intercept_remote",
    "serve",
]


class InterceptHandler(BaseHTTPRequestHandler):
    runtime: AgentRuntime
    authenticator: LocalDecisionAuthenticator
    require_credential: bool = False
    audience: str = "agentd://local"

    def log_message(self, format: str, *args: Any) -> None:
        del format, args

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        if path == "/health":
            try:
                self.runtime.workspace.trust.verify()
            except TrustIntegrityError as exc:
                self._send(503, {"ok": False, "error": str(exc)})
                return
            policy = self.runtime.workspace.sync_policy()
            self._send(
                200,
                {
                    "ok": True,
                    "kid": self.runtime.workspace.trust.kid,
                    **policy,
                },
            )
            return
        if path == "/v1/policy":
            try:
                self.runtime.workspace.trust.verify()
            except TrustIntegrityError as exc:
                self._send(503, {"ok": False, "error": str(exc)})
                return
            policy = self.runtime.workspace.sync_policy()
            policy["kid"] = self.runtime.workspace.trust.kid
            self._send(200, policy)
            return
        if path == "/v1/capabilities":
            query = parse_qs(parsed.query)
            name = (query.get("name") or [None])[0]
            if name:
                described = self.runtime.workspace.describe_capability(name)
                if described is None:
                    self._send(404, {"error": "not found", "id": name})
                    return
                self._send(200, described)
                return
            self._send(200, {"capabilities": self.runtime.workspace.capability_catalog()})
            return
        if path == "/v1/hunk":
            self._hunk(parse_qs(parsed.query))
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path.rstrip("/")
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid json"})
            return
        if path == "/v1/sync":
            try:
                self.runtime.workspace.trust.verify()
            except TrustIntegrityError as exc:
                self._send(503, {"ok": False, "error": str(exc)})
                return
            policy = self.runtime.workspace.sync_policy()
            policy["kid"] = self.runtime.workspace.trust.kid
            self._send(200, policy)
            return
        if path == "/v1/grants":
            self._grants(payload)
            return
        if path == "/v1/events":
            try:
                self._bind_runtime_identity(payload)
            except CredentialError as exc:
                if self.require_credential:
                    self._send(200, _credential_deny(exc.reason))
                    return
            self._events(payload)
            return
        if path != "/v1/intercept":
            self._send(404, {"error": "not found"})
            return
        payload.pop("execute", None)
        try:
            self._bind_runtime_identity(payload)
        except CredentialError as exc:
            self._send(200, _credential_deny(exc.reason))
            return
        adapter = str(payload.get("adapter") or "mcp")
        try:
            if adapter in {"claude_code", "claude-code"}:
                result = handle_claude_code_pre_tool_use(self.runtime, payload)
            elif adapter in {"cursor"}:
                result = handle_cursor_hook(self.runtime, payload)
            else:
                result = handle_mcp_tool_call(self.runtime, payload)
        except TrustIntegrityError as exc:
            self._send(
                503,
                {
                    "outcome": "deny",
                    "allowed": False,
                    "executed": False,
                    "error": str(exc),
                },
            )
            return
        self._send(200, result)

    def _grants(self, payload: dict[str, Any]) -> None:
        ws = self.runtime.workspace
        ws.entities.reload()
        action = str(payload.get("action") or "")
        try:
            if action == "request":
                auth_id = ws.entities.request(
                    principal=str(payload.get("principal") or ""),
                    capability_id=str(payload.get("capability") or ""),
                    scoped_to=payload.get("scoped_to") or [],
                    must_confirm=bool(payload.get("must_confirm")),
                    constraints=payload.get("constraints") or None,
                    session=payload.get("session") or None,
                    valid_until=payload.get("valid_until") or None,
                )
                ws.project()
                self._send(200, {"id": auth_id, "grant_status": "pending"})
                return
            if action == "end-session":
                ended = ws.entities.end_session(
                    str(payload.get("session") or payload.get("occurrence") or ""),
                    by=str(payload.get("by") or ""),
                )
                ws.project()
                self._send(200, {"action": "end-session", "ids": ended})
                return
            auth_id = str(payload.get("id") or "")
            by = str(payload.get("by") or "")
            if action == "approve":
                ws.entities.approve(
                    auth_id,
                    by=by,
                    constraints=payload.get("constraints") or None,
                    session=payload.get("session") or None,
                    durable=bool(payload.get("durable")),
                    valid_until=payload.get("valid_until") or None,
                )
            elif action == "deny":
                ws.entities.deny(auth_id, by=by)
            elif action == "revoke":
                ws.entities.revoke(auth_id, revoked_by=by)
            else:
                self._send(400, {"error": "unknown action"})
                return
        except KeyError as exc:
            self._send(404, {"error": "not found", "id": str(exc)})
            return
        except GrantLifecycleError as exc:
            self._send(409, {"error": str(exc)})
            return
        except ConstraintError as exc:
            self._send(400, {"error": str(exc)})
            return
        ws.project()
        self._send(200, {"id": auth_id, "action": action})

    def _events(self, payload: dict[str, Any]) -> None:
        """Record post-action telemetry. Never calls authorize()."""
        from control_kernel.events import EventError, ingest_reported_event

        items = payload.get("events")
        if items is None:
            items = [payload]
        if not isinstance(items, list) or not items:
            self._send(400, {"error": "events required"})
            return
        actor = payload.get("actor")
        recorded: list[dict[str, Any]] = []
        try:
            at = self.runtime.workspace.clock.now()
            for item in items:
                if not isinstance(item, dict):
                    self._send(400, {"error": "invalid event"})
                    return
                if actor and not item.get("actor"):
                    item = {**item, "actor": actor}
                try:
                    from agentctl.intent import annotate_reported_event

                    item = annotate_reported_event(
                        item,
                        records=self.runtime.workspace.records,
                        root=str(self.runtime.workspace.root),
                    )
                except Exception:
                    pass
                recorded.append(
                    ingest_reported_event(self.runtime.workspace.records, item, at=at)
                )
        except EventError as exc:
            self._send(400, {"error": str(exc)})
            return
        self._send(200, {"recorded": recorded, "count": len(recorded)})

    def _hunk(self, query: dict[str, list[str]]) -> None:
        """REQ / risk / Accept-Reject for one path. Observer, not authorize()."""
        path = (query.get("path") or [None])[0]
        if not path:
            self._send(400, {"ok": False, "error": "path required"})
            return
        try:
            from agentctl.hunk import annotate_path, render_hunk

            note = annotate_path(
                str(path),
                records=self.runtime.workspace.records,
                root=str(self.runtime.workspace.root),
            )
            note["ok"] = True
            note["message"] = render_hunk(note)
            self._send(200, note)
        except Exception as exc:
            self._send(200, {"ok": False, "error": str(exc), "path": path})

    def _bind_runtime_identity(self, payload: dict[str, Any]) -> None:
        token = _extract_token(self.headers, payload)
        payload.pop("actor_token", None)
        payload.pop("credential", None)
        claimed = payload.get("actor")
        principal = self.authenticator.authenticate(
            RuntimeRequest(
                claimed_actor=str(claimed) if claimed else None,
                occurrence=str(payload["occurrence"]) if payload.get("occurrence") else None,
                credential=token,
                audience=self.audience,
                at=self.runtime.workspace.clock.now(),
                require_signed=self.require_credential,
            )
        )
        payload["actor"] = principal.agent_id
        if principal.occurrence_id and not payload.get("occurrence"):
            payload["occurrence"] = principal.occurrence_id
        payload["_principal"] = principal
        payload["_identity_assurance"] = principal.assurance.level
        payload["_credential_claims"] = principal.claims

    def _send(self, code: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _extract_token(headers: Any, payload: dict[str, Any]) -> str | None:
    header = headers.get("X-Agentd-Token") if headers else None
    if isinstance(header, str) and header.strip():
        return header.strip()
    auth = headers.get("Authorization") if headers else None
    if isinstance(auth, str) and auth.lower().startswith("bearer "):
        return auth[7:].strip() or None
    raw = payload.get("actor_token") or payload.get("credential")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return None


def _credential_deny(reason: str) -> dict[str, Any]:
    return {
        "outcome": "deny",
        "allowed": False,
        "executed": False,
        "permissionDecision": "deny",
        "permission": "deny",
        "denied_reason": reason,
        "reason": reason,
    }


def serve(
    workspace: Workspace,
    *,
    host: str = DEFAULT_BIND,
    port: int = DEFAULT_PORT,
    require_credential: bool = False,
    audience: str = "agentd://local",
) -> ThreadingHTTPServer:
    handler = type(
        "BoundInterceptHandler",
        (InterceptHandler,),
        {
            "runtime": AgentRuntime(workspace),
            "authenticator": LocalDecisionAuthenticator(
                workspace.trust, audience=audience, replay=workspace.replay
            ),
            "require_credential": require_credential,
            "audience": audience,
        },
    )
    server = ThreadingHTTPServer((host, port), handler)
    return server
