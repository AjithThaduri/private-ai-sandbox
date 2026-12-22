"""In-process fixtures: the real application code with a temporary state
directory, random keys and a scripted stand-in for the model. Used for fast,
deterministic tests of access control, masking, audit and fail-closed paths.
Live tests against the real sandboxed runtime and model are in
scripts/verify_security.py.
"""

from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from app import config
from app.documents.retrieval import Index
from app.documents.storage import parse_seed
from app.llm.inference import ModelUnavailableError
from app.runtime import Runtime
from app.security.audit import AuditLog
from app.security.auth import SessionStore, UserStore
from app.web.server import create_app
from helpers import BASE, CONFINED, MODEL, PASSWORDS


class ScriptedLLM:
    """Records every prompt it receives; answers with a scripted reply or,
    by default, with the first context line after the passage header."""

    def __init__(self):
        self.calls: list[list[dict]] = []
        self.reply: str | None = None
        self.available = True
        self.pid = 0
        self.stopped = False

    def chat(self, messages, max_tokens=200):
        if not self.available:
            raise ModelUnavailableError("down")
        self.calls.append(messages)
        if self.reply is not None:
            return self.reply, {}
        user = messages[-1]["content"]
        ctx = user.split("CONTEXT:\n", 1)[1].split("\n\nQUESTION:", 1)[0]
        lines = [line for line in ctx.splitlines() if line and not line.startswith("[DOC-")]
        return " ".join(lines[1:3]), {}

    def stop(self):
        self.stopped = True

    def prompt_text(self) -> str:
        return "\n".join(m["content"] for call in self.calls for m in call)


DOCS = [parse_seed(p) for p in sorted(config.SEED_DIR.glob("DOC-*.md"))]


@pytest.fixture()
def rt(tmp_path):
    docs = list(DOCS)
    index = Index(docs)
    users_file = tmp_path / "users.json"
    UserStore.write(users_file, [
        {"user_id": "USR-001", "username": "employee", "role": "employee", "display_name": "Alex Morgan",
         "employee_id": "EMP-92841", "password": PASSWORDS["employee"]},
        {"user_id": "USR-002", "username": "manager", "role": "manager", "display_name": "Priya Raman",
         "employee_id": "EMP-93017", "password": PASSWORDS["manager"]},
        {"user_id": "USR-003", "username": "auditor", "role": "auditor", "display_name": "A", "password": PASSWORDS["auditor"]},
        {"user_id": "USR-009", "username": "intern", "role": "contractor", "display_name": "I", "password": PASSWORDS["intern"]},
    ])
    key = secrets.token_bytes(32)
    audit = AuditLog(tmp_path / "audit.jsonl", key)
    return Runtime(docs=docs, index=index, users=UserStore(users_file), sessions=SessionStore(),
                   audit=audit, audit_key=key, llm=ScriptedLLM(), model=MODEL, startup_check=CONFINED)


@pytest.fixture()
def client(rt):
    return TestClient(create_app(rt), base_url=BASE)
