"""Signing key providers. The kernel signs through this seam, not raw key files.

``LocalEncryptedKeyProvider`` is at-rest protection: the wrap secret lives next
to the PEM. Runtime compromise of the workspace still yields the signing key.
OS keychain / TPM / KMS / HSM stay future implementations of the same protocol.
"""

from __future__ import annotations

import base64
from hashlib import sha256
from pathlib import Path
import secrets
from typing import Protocol
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

class TrustIntegrityError(RuntimeError):
    """Signed mutation log or wrapped key is not authentic. Fail closed."""


_ACP_MAGIC = b"ACP1"
_PBKDF2_ITERS = 120_000
_SALT_LEN = 16
_NONCE_LEN = 12
_KEY_LEN = 32


class SigningKeyProvider(Protocol):
    """Private signing capability. Verification may use only the public half."""

    kid: str

    def sign(self, message: bytes) -> bytes: ...

    def verify(self, message: bytes, signature: bytes) -> None: ...


class LocalEncryptedKeyProvider:
    """PBKDF2+AES-GCM wrapped Ed25519 under ``trust/keys/``.

    Encryption protects copied disks, not a compromised workspace process.
    The wrap secret is adjacent (``keys/wrap``). That is Level 1 / local Level 2.
    """

    def __init__(self, keys_dir: str | Path) -> None:
        self.keys_dir = Path(keys_dir)
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self._priv, self.kid = self._load_or_create()

    def sign(self, message: bytes) -> bytes:
        return self._priv.sign(message)

    def verify(self, message: bytes, signature: bytes) -> None:
        self._priv.public_key().verify(signature, message)

    def public_bytes(self) -> bytes:
        return self._priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def _load_or_create(self) -> tuple[Ed25519PrivateKey, str]:
        pem_path = self.keys_dir / "ed25519.pem"
        pub_path = self.keys_dir / "ed25519.pub"
        kid_path = self.keys_dir / "kid"
        wrap_path = self.keys_dir / "wrap"
        password = _wrap_password(wrap_path)
        if pem_path.exists():
            raw = pem_path.read_bytes()
            priv = _load_private_key(raw, password)
            if not _is_acp1(raw):
                _write_encrypted_pem(pem_path, priv, password)
            kid = kid_path.read_text(encoding="utf-8").strip()
            return priv, kid
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        _write_encrypted_pem(pem_path, priv, password)
        raw_pub = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        pub_path.write_bytes(raw_pub)
        kid = sha256(raw_pub).hexdigest()[:16]
        kid_path.write_text(kid + "\n", encoding="utf-8")
        return priv, kid


class SigningKeyNotImplemented(NotImplementedError):
    """Hardware or remote signing is designed, not built. Not an allow."""

    def __init__(self, transport: str) -> None:
        self.transport = transport
        super().__init__(
            f"{transport} signing is a key-custody interface; keep private "
            "material outside the workspace. Not implemented."
        )


class OSKeychainProvider:
    def __init__(self) -> None:
        raise SigningKeyNotImplemented("os_keychain")


class TPMProvider:
    def __init__(self) -> None:
        raise SigningKeyNotImplemented("tpm")


class CloudKMSProvider:
    def __init__(self) -> None:
        raise SigningKeyNotImplemented("cloud_kms")


class HSMProvider:
    def __init__(self) -> None:
        raise SigningKeyNotImplemented("hsm")


def _wrap_password(wrap_path: Path) -> bytes:
    if wrap_path.exists():
        return wrap_path.read_bytes().split(b"\n", 1)[0].strip() or wrap_path.read_bytes()
    secret = uuid4().hex.encode("ascii")
    wrap_path.write_bytes(secret + b"\n")
    try:
        wrap_path.chmod(0o600)
    except OSError:
        pass
    return secret


def _pem_payload(raw: bytes) -> bytes | None:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.startswith("-----")
    ]
    if not lines:
        return None
    try:
        return base64.b64decode("".join(lines), validate=False)
    except ValueError:
        return None


def _is_acp1(raw: bytes) -> bool:
    payload = _pem_payload(raw)
    return payload is not None and payload.startswith(_ACP_MAGIC)


def _load_acp1(payload: bytes, password: bytes) -> Ed25519PrivateKey:
    prefix = len(_ACP_MAGIC)
    need = prefix + _SALT_LEN + _NONCE_LEN + 16
    if len(payload) < need:
        raise TrustIntegrityError("truncated wrapped key")
    salt = payload[prefix : prefix + _SALT_LEN]
    nonce = payload[prefix + _SALT_LEN : prefix + _SALT_LEN + _NONCE_LEN]
    ciphertext = payload[prefix + _SALT_LEN + _NONCE_LEN :]
    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=salt,
        iterations=_PBKDF2_ITERS,
    ).derive(password)
    try:
        seed = AESGCM(key).decrypt(nonce, ciphertext, _ACP_MAGIC)
    except InvalidTag as exc:
        raise TrustIntegrityError("wrapped key failed to decrypt") from exc
    try:
        return Ed25519PrivateKey.from_private_bytes(seed)
    except ValueError as exc:
        raise TrustIntegrityError("wrapped key is not Ed25519") from exc


def _load_private_key(raw: bytes, password: bytes) -> Ed25519PrivateKey:
    payload = _pem_payload(raw)
    if payload is not None and payload.startswith(_ACP_MAGIC):
        return _load_acp1(payload, password)
    try:
        priv = serialization.load_pem_private_key(raw, password=password)
    except (ValueError, TypeError):
        priv = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise TrustIntegrityError("unexpected key type")
    return priv


def _write_encrypted_pem(pem_path: Path, priv: Ed25519PrivateKey, password: bytes) -> None:
    seed = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    salt = secrets.token_bytes(_SALT_LEN)
    nonce = secrets.token_bytes(_NONCE_LEN)
    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=salt,
        iterations=_PBKDF2_ITERS,
    ).derive(password)
    ciphertext = AESGCM(key).encrypt(nonce, seed, _ACP_MAGIC)
    blob = _ACP_MAGIC + salt + nonce + ciphertext
    body = base64.encodebytes(blob).decode("ascii")
    pem_path.write_text(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
        + body
        + "-----END ENCRYPTED PRIVATE KEY-----\n",
        encoding="ascii",
    )
    try:
        pem_path.chmod(0o600)
    except OSError:
        pass
