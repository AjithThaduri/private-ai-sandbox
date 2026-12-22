"""Keychain access fails closed (keyring is stubbed: the real Keychain is never touched)."""

import base64

import keyring
import pytest

from app.security import keystore
from app.security.keystore import KeyUnavailableError


@pytest.fixture()
def keychain(monkeypatch):
    store: dict[str, str] = {}
    monkeypatch.setattr(keyring, "get_password", lambda _service, name: store.get(name))
    monkeypatch.setattr(keyring, "set_password", lambda _service, name, value: store.__setitem__(name, value))
    return store


def test_created_keys_are_256_bit_and_not_rotated_by_default(keychain):
    assert keystore.create_keys() == list(keystore.KEY_NAMES)
    first = keystore.get_key("document-dek")
    assert len(first) == 32
    assert keystore.create_keys() == []
    assert keystore.get_key("document-dek") == first
    assert keystore.create_keys(rotate=True) == list(keystore.KEY_NAMES)
    assert keystore.get_key("document-dek") != first


@pytest.mark.parametrize("stored", [None, "not base64!", base64.b64encode(b"short").decode()])
def test_missing_malformed_or_short_key_is_refused(keychain, stored):
    if stored is not None:
        keychain["audit-hmac"] = stored
    with pytest.raises(KeyUnavailableError):
        keystore.get_key("audit-hmac")


def test_keychain_error_is_refused(monkeypatch):
    def locked(*_args):
        raise keyring.errors.KeyringLocked("locked")
    monkeypatch.setattr(keyring, "get_password", locked)
    with pytest.raises(KeyUnavailableError):
        keystore.get_key("document-dek")
