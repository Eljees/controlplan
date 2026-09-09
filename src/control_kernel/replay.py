"""Allowlist of live credential ``jti`` values.

``jti`` is unique at issue time. Without this cache a reminted token leaves the
previous bearer valid until TTL. Re-issue of the same
``(agent_id, occurrence, audience)`` slot supersedes the prior ``jti``.
``verify()`` denies unknown or superseded ids as ``credential_replay``.
"""

from __future__ import annotations

import json
from pathlib import Path
import threading
from typing import Any

from control_kernel.atomic import atomic_write_text
from control_kernel.credential import DEFAULT_AUDIENCE, CredentialError
from control_kernel.time import iso_now, parse_iso


def credential_slot(claims: dict[str, Any]) -> str:
    agent = str(claims.get("agent_id") or "")
    occurrence = str(claims.get("occurrence_id") or "")
    audience = str(claims.get("audience") or DEFAULT_AUDIENCE)
    return f"{agent}|{occurrence}|{audience}"


class ReplayCache:
    """Persisted live-jti set. 0600. Fail closed on a missing ``jti``."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def register(self, claims: dict[str, Any]) -> None:
        jti = str(claims.get("jti") or "")
        if not jti:
            raise CredentialError("invalid_credential", "missing jti")
        slot = credential_slot(claims)
        now = parse_iso(iso_now())
        with self._lock:
            body = self._load()
            self._purge(body, at=now)
            stale = [
                key
                for key, row in body["entries"].items()
                if str(row.get("slot") or "") == slot and key != jti
            ]
            for key in stale:
                del body["entries"][key]
            body["entries"][jti] = {
                "slot": slot,
                "agent_id": str(claims.get("agent_id") or ""),
                "occurrence_id": str(claims.get("occurrence_id") or ""),
                "audience": str(claims.get("audience") or DEFAULT_AUDIENCE),
                "expires_at": str(claims.get("expires_at") or ""),
                "kid": str(claims.get("kid") or ""),
            }
            self._write(body)

    def check(self, claims: dict[str, Any], *, at: str | None = None) -> None:
        jti = str(claims.get("jti") or "")
        if not jti:
            raise CredentialError("credential_replay", "missing jti")
        now = parse_iso(at or iso_now())
        with self._lock:
            body = self._load()
            self._purge(body, at=now)
            row = body["entries"].get(jti)
            if row is None:
                self._write(body)
                raise CredentialError("credential_replay", f"unknown or superseded jti {jti}")
            if str(row.get("agent_id") or "") != str(claims.get("agent_id") or ""):
                raise CredentialError("credential_replay", "jti bound to a different agent")
            expires = str(row.get("expires_at") or "")
            if expires and expires <= now:
                del body["entries"][jti]
                self._write(body)
                raise CredentialError("credential_expired", "credential expired")

    def revoke(self, *, jti: str | None = None, agent_id: str | None = None) -> list[str]:
        if not jti and not agent_id:
            raise CredentialError("invalid_credential", "revoke requires --jti or --actor")
        with self._lock:
            body = self._load()
            dropped: list[str] = []
            for key, row in list(body["entries"].items()):
                if jti and key == jti:
                    dropped.append(key)
                    del body["entries"][key]
                elif agent_id and str(row.get("agent_id") or "") == agent_id:
                    dropped.append(key)
                    del body["entries"][key]
            self._write(body)
        return dropped

    def contains(self, jti: str) -> bool:
        with self._lock:
            return jti in self._load()["entries"]

    def _purge(self, body: dict[str, Any], *, at: str) -> None:
        for key, row in list(body["entries"].items()):
            expires = str(row.get("expires_at") or "")
            if expires and expires <= at:
                del body["entries"][key]

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "entries": {}}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"version": 1, "entries": {}}
        if not isinstance(raw, dict):
            return {"version": 1, "entries": {}}
        entries = raw.get("entries")
        if not isinstance(entries, dict):
            entries = {}
        return {"version": 1, "entries": {str(key): value for key, value in entries.items() if isinstance(value, dict)}}

    def _write(self, body: dict[str, Any]) -> None:
        atomic_write_text(
            self.path,
            json.dumps(body, sort_keys=True, indent=2) + "\n",
            mode=0o600,
        )
