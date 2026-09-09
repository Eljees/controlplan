from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4

from cryptography.exceptions import InvalidSignature

from control_kernel.signing import LocalEncryptedKeyProvider, TrustIntegrityError

if TYPE_CHECKING:
    from control_kernel.signing import SigningKeyProvider

from control_kernel.time import iso_now

__all__ = ["TrustIntegrityError", "TrustLog", "mutation_digest"]


def _canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def mutation_digest(body: dict) -> str:
    return sha256(_canonical(body)).hexdigest()


class TrustLog:
    """Append-only Ed25519 mutation log. Signing goes through a key provider."""

    def __init__(
        self,
        root: str | Path,
        *,
        keys: SigningKeyProvider | None = None,
    ) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.keys_dir = self.root / "keys"
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.root / "mutations.jsonl"
        self.store_id_path = self.root / "store-id"
        self._keys = keys or LocalEncryptedKeyProvider(self.keys_dir)
        self.kid = self._keys.kid
        self.store_id = self._load_or_create_store_id()

    def append(self, op: str, actor: str, payload: dict) -> dict:
        records = self._read_records()
        self.verify_records(records)
        seq = len(records) + 1
        prev = records[-1]["digest"] if records else "0" * 64
        body = {
            "prev": prev,
            "op": op,
            "actor": actor,
            "payload": payload,
            "at": iso_now(),
            "store_id": self.store_id,
            "seq": seq,
            "kid": self.kid,
        }
        digest = mutation_digest(body)
        sig = self._keys.sign(_canonical(body)).hex()
        record = {**body, "digest": digest, "sig": sig, "alg": "ed25519"}
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def verify(self) -> None:
        self.verify_records(self._read_records())

    def verify_records(self, records: list[dict]) -> None:
        prev = "0" * 64
        for index, record in enumerate(records, start=1):
            sig_hex = record.get("sig")
            digest = record.get("digest")
            body = {
                key: record[key]
                for key in ("prev", "op", "actor", "payload", "at", "store_id", "seq", "kid")
            }
            if record.get("store_id") != self.store_id:
                raise TrustIntegrityError("foreign store_id")
            if record.get("seq") != index:
                raise TrustIntegrityError("reordered or gapped sequence")
            if record.get("prev") != prev:
                raise TrustIntegrityError("broken hash chain")
            if mutation_digest(body) != digest:
                raise TrustIntegrityError("digest mismatch")
            try:
                self._keys.verify(_canonical(body), bytes.fromhex(str(sig_hex)))
            except (InvalidSignature, ValueError) as exc:
                raise TrustIntegrityError("invalid signature") from exc
            prev = digest

    def restore_verified(self) -> list[dict]:
        records = self._read_records()
        self.verify_records(records)
        return records

    def seq(self) -> int:
        return len(self._read_records())

    def _read_records(self) -> list[dict]:
        if not self.log_path.exists():
            return []
        lines = [
            line for line in self.log_path.read_text(encoding="utf-8").splitlines() if line.strip()
        ]
        try:
            return [json.loads(line) for line in lines]
        except json.JSONDecodeError as exc:
            raise TrustIntegrityError("truncated or corrupt mutation log") from exc

    def _load_or_create_store_id(self) -> str:
        if self.store_id_path.exists():
            return self.store_id_path.read_text(encoding="utf-8").strip()
        store_id = uuid4().hex
        self.store_id_path.write_text(store_id + "\n", encoding="utf-8")
        return store_id

    def sign_canonical(self, body: dict) -> bytes:
        """Ed25519 over canonical JSON. Used by capability credentials, not grants."""
        return self._keys.sign(_canonical(body))

    def verify_canonical(self, body: dict, signature: bytes) -> None:
        self._keys.verify(_canonical(body), signature)
