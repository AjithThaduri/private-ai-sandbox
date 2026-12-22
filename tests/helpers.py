"""Shared test values and a signed-in client helper."""

import secrets

from fastapi.testclient import TestClient

from app import config
from app.llm.integrity import ModelInfo
from app.security.attestation import Attestation

PASSWORDS = {u: secrets.token_urlsafe(16) for u in ("employee", "manager", "auditor", "intern")}
BASE = f"http://127.0.0.1:{config.PORT}"
MODEL = ModelInfo("Test model", "test.gguf", "0" * 64, "local/test", "0" * 40, "test", "llama.cpp test")
# An attestation result in which every probe was refused.
CONFINED = Attestation(checked_at="2026-12-20T09:00:00+05:30", pid=1, kernel_sandboxed=True, probes=[],
                       filesystem=[], egress_blocked=True, filesystem_confined=True)


def login(client: TestClient, username: str) -> TestClient:
    """A new client, signed in as `username`, sharing the app of `client`."""
    c = TestClient(client.app, base_url=BASE)
    r = c.post("/api/login", json={"username": username, "password": PASSWORDS[username]})
    assert r.status_code == 200, r.text
    return c
