"""Encrypted document store (application-layer encryption at rest).

Each document is stored as one JSON envelope:
    {id, title, classification, subject, manager, alg, nonce, ciphertext}
encrypted with AES-256-GCM (pyca/cryptography). The document id, title,
classification, subject (whose personal record it is, if any) and manager (who
that person reports to) are bound as Associated Data, so a ciphertext cannot be
relabelled (e.g. RESTRICTED -> INTERNAL), reassigned to another employee or
another manager, or swapped without detection.
Decryption failure aborts startup (fail closed).

Plaintext never touches disk at runtime: documents are decrypted into memory
and indexed in an in-memory SQLite database.
This complements, and does not replace, FileVault full-disk encryption.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import config

CLASSIFICATIONS = ("INTERNAL", "CONFIDENTIAL", "RESTRICTED")
_HEADER = re.compile(r"\A---\n(.*?)\n---\n(.*)\Z", re.S)


class IntegrityError(RuntimeError):
    """A stored document is missing, malformed, tampered with or under the wrong key."""


@dataclass(frozen=True)
class Document:
    id: str
    title: str
    classification: str
    body: str
    subject: str | None = None  # employee ID, for a personal record; None for company documents
    manager: str | None = None  # employee ID of the subject's reporting manager


def parse_seed(path: Path) -> Document:
    m = _HEADER.match(path.read_text(encoding="utf-8"))
    if not m:
        raise ValueError(f"{path.name}: missing header")
    meta = dict(line.split(":", 1) for line in m.group(1).splitlines() if ":" in line)
    meta = {k.strip(): v.strip() for k, v in meta.items()}
    if meta.get("classification") not in CLASSIFICATIONS:
        raise ValueError(f"{path.name}: unknown classification")
    return Document(meta["id"], meta["title"], meta["classification"], m.group(2),
                    meta.get("subject") or None, meta.get("manager") or None)


def _aad(doc_id: str, title: str, classification: str, subject: str | None, manager: str | None) -> bytes:
    return json.dumps([doc_id, title, classification, subject, manager], ensure_ascii=False).encode()


def encrypt_document(doc: Document, key: bytes, out_dir: Path) -> Path:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, doc.body.encode("utf-8"),
                             _aad(doc.id, doc.title, doc.classification, doc.subject, doc.manager))
    env = {"id": doc.id, "title": doc.title, "classification": doc.classification, "subject": doc.subject,
           "manager": doc.manager, "alg": "AES-256-GCM",
           "nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ct).decode()}
    path = out_dir / f"{doc.id}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(env, indent=1, ensure_ascii=False))
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    return path


def load_documents(key: bytes, store: Path | None = None) -> list[Document]:
    store = store or config.DOC_STORE
    docs = []
    for path in sorted(store.glob("DOC-*.json")):
        try:
            env = json.loads(path.read_text())
            if env["alg"] != "AES-256-GCM" or env["classification"] not in CLASSIFICATIONS:
                raise ValueError("unsupported algorithm or classification")
            if env["id"] != path.stem or any(d.id == env["id"] for d in docs):
                raise ValueError("file name does not match the document id, or a duplicate id")
            body = AESGCM(key).decrypt(base64.b64decode(env["nonce"]), base64.b64decode(env["ciphertext"]),
                                       _aad(env["id"], env["title"], env["classification"], env["subject"],
                                            env["manager"]))
        except InvalidTag:
            raise IntegrityError(f"{path.name}: authentication failed (tampered or wrong key)") from None
        except (ValueError, KeyError, TypeError):
            raise IntegrityError(f"{path.name}: invalid envelope") from None
        docs.append(Document(env["id"], env["title"], env["classification"], body.decode("utf-8"), env["subject"],
                         env["manager"]))
    if not docs:
        raise IntegrityError("document store is empty; run `make init`")
    return docs
