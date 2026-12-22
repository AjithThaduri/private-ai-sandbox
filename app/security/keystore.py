"""Key management: keys are kept in the macOS Keychain, separate from data.

Keys
  document-dek  256-bit AES-GCM data-encryption key for the document store
  audit-hmac    256-bit HMAC-SHA256 key for the tamper-evident audit chain

Keys are generated with the OS CSPRNG (secrets.token_bytes) at `init`, never
written to disk by this application and never logged. If a key is missing at
runtime the application refuses to start (fail closed).
Production: replace with an HSM / KMS under the organisation's control.
"""

from __future__ import annotations

import base64
import secrets

import keyring
from keyring.backends import macOS

from app import config

KEY_NAMES = ("document-dek", "audit-hmac")

# The macOS Keychain, always: an environment variable cannot swap in another backend.
keyring.set_keyring(macOS.Keyring())


class KeyUnavailableError(RuntimeError):
    """A key is missing, unreadable or malformed in the Keychain."""


def _get(name: str) -> bytes | None:
    try:
        v = keyring.get_password(config.KEYCHAIN_SERVICE, name)
        return base64.b64decode(v, validate=True) if v else None
    except (ValueError, keyring.errors.KeyringError) as e:
        raise KeyUnavailableError(f"key '{name}' unreadable ({type(e).__name__})") from None


def get_key(name: str) -> bytes:
    k = _get(name)
    if k is None or len(k) != 32:
        raise KeyUnavailableError(f"key '{name}' unavailable in keychain service '{config.KEYCHAIN_SERVICE}'")
    return k


def create_keys(rotate: bool = False) -> list[str]:
    created = []
    for name in KEY_NAMES:
        if rotate or _get(name) is None:
            keyring.set_password(config.KEYCHAIN_SERVICE, name, base64.b64encode(secrets.token_bytes(32)).decode())
            created.append(name)
    return created


def delete_keys() -> None:
    for name in KEY_NAMES:
        try:
            keyring.delete_password(config.KEYCHAIN_SERVICE, name)
        except keyring.errors.PasswordDeleteError:
            pass
