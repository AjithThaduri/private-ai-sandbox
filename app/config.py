"""Runtime configuration. Paths only, no secrets.

Secrets (document key, audit HMAC key) live in the macOS Keychain, see keystore.py.
All runtime state lives under STATE_DIR, whose name ends in '.noindex' so that
Spotlight does not index it.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

STATE_DIR = Path(os.environ.get("PAS_STATE_DIR", ROOT / "var.noindex")).resolve()
RUN_DIR = Path(os.environ.get("PAS_RUN_DIR", ROOT / "run")).resolve()

DOC_STORE = STATE_DIR / "documents"   # AES-256-GCM encrypted documents
AUDIT_FILE = STATE_DIR / "audit" / "audit.jsonl"
LOG_DIR = STATE_DIR / "logs"
USERS_FILE = STATE_DIR / "users.json"   # Argon2id hashes only

SEED_DIR = ROOT / "data" / "seed"
MODEL_DIR = ROOT / "models"
MODEL_MANIFEST = MODEL_DIR / "MANIFEST.json"
STATIC_DIR = ROOT / "app" / "web" / "static"

LLM_SOCKET = RUN_DIR / "llm.sock"
LLM_KEY_FILE = RUN_DIR / "llm-api-key"
LLAMA_SERVER = os.environ.get("PAS_LLAMA_SERVER") or shutil.which("llama-server") or "/opt/homebrew/bin/llama-server"

HOST = "127.0.0.1"   # never 0.0.0.0: the sandbox does not restrict bind addresses
PORT = int(os.environ.get("PAS_PORT", "8700"))
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}

KEYCHAIN_SERVICE = os.environ.get("PAS_KEYCHAIN_SERVICE", "private-ai-sandbox")

SESSION_TTL_S = 60 * 60          # absolute lifetime of a session
SESSION_IDLE_TTL_S = 15 * 60     # a session unused for this long ends, whatever its age
ATTEST_INTERVAL_S = 30   # periodic re-attestation of confinement (seconds)

# Model files this build accepts (SHA-256 of the GGUF, as published at the
# pinned revision; see scripts/fetch_model.sh). The manifest must name one of
# these, so editing models/MANIFEST.json cannot admit a different model.
PINNED_MODEL_SHA256 = {
    "662b0626cd58f443baea23559b469df6576a81d349649c59413b36a9fb32eb29": "IBM Granite 4.1 3B Instruct Q4_K_M",  # pragma: allowlist secret (public model hash)
    "9ed150d4367e68df0ac8e1540f6ddc65b42d0ee26378329d1ecbca60f93fc5f8": "Ministral 3 3B Instruct 2512 Q4_K_M",  # pragma: allowlist secret (public model hash)
    "8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52": "Gemma 4 E2B it Q4_0",  # pragma: allowlist secret (public model hash)
}

MAX_QUESTION_CHARS = 500
MAX_BODY_BYTES = 8 * 1024   # largest request body accepted (a question is at most 500 characters)
AUDIT_ANON_LIMIT, AUDIT_ANON_WINDOW_S = 60, 60  # unauthenticated events written one by one per window; the rest are counted
AUDIT_TEXT_MAX = 300        # caller-influenced audit text is cut to this length before it is masked or stored
MAX_TOKENS = 200
ASK_LIMIT, ASK_WINDOW_S = 6, 60   # questions one user may ask per window; one at a time (shared, slow model)
HISTORY_PER_USER = 60     # recent answers kept in memory per user (never written to disk)
CONTEXT_CHUNKS = 3


def ensure_dirs() -> None:
    for d in (STATE_DIR, DOC_STORE, AUDIT_FILE.parent, LOG_DIR, RUN_DIR):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
