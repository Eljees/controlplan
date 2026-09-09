from __future__ import annotations

from pathlib import Path

import pytest

from control_kernel.signing import (
    CloudKMSProvider,
    HSMProvider,
    LocalEncryptedKeyProvider,
    OSKeychainProvider,
    SigningKeyNotImplemented,
    TPMProvider,
)
from control_kernel.trust import TrustLog


def test_local_provider_signs_and_trust_log_uses_it(tmp_path: Path) -> None:
    keys = LocalEncryptedKeyProvider(tmp_path / "keys")
    log = TrustLog(tmp_path / "trust", keys=keys)
    log.append("grant", "user:owner", {"principal": "agent:coder"})
    log.verify()
    assert keys.kid == log.kid


def test_hardware_providers_are_designed_not_implemented() -> None:
    for cls, name in (
        (OSKeychainProvider, "os_keychain"),
        (TPMProvider, "tpm"),
        (CloudKMSProvider, "cloud_kms"),
        (HSMProvider, "hsm"),
    ):
        with pytest.raises(SigningKeyNotImplemented) as exc:
            cls()
        assert exc.value.transport == name
