"""Operator commands (run outside the sandbox; they need the Keychain and the
seed files, never the network).

  python -m app.cli init [--reset-users]   create keys, encrypt documents, create users
  python -m app.cli verify-audit [--anchor A]  verify the audit HMAC chain (and, with an anchor, that
                                           the log still holds the anchored record: detects truncation)
  python -m app.cli audit-anchor           print the chain head to store outside this machine
  python -m app.cli destroy                delete runtime state and Keychain keys
"""

from __future__ import annotations

import argparse
import getpass
import shutil
import sys
from pathlib import Path

from app import config
from app.documents.storage import encrypt_document, parse_seed
from app.llm.integrity import ENGINE_LOCK, engine_version, pin_engine
from app.security import keystore
from app.security.audit import check_anchor, format_anchor, parse_anchor, verify_chain
from app.security.auth import UserStore

# Synthetic people. employee_id links an account to its own personal record.
DEMO_USERS = [
    {"user_id": "USR-001", "username": "employee", "role": "employee", "display_name": "Alex Morgan",
     "employee_id": "EMP-92841"},
    {"user_id": "USR-002", "username": "manager", "role": "manager", "display_name": "Priya Raman",
     "employee_id": "EMP-93017"},
    {"user_id": "USR-003", "username": "auditor", "role": "auditor", "display_name": "Meera Iyer",
     "employee_id": None},
]


def pin(force: bool = True) -> None:
    if ENGINE_LOCK.exists() and not force:
        print(f"engine: already pinned ({ENGINE_LOCK.relative_to(config.ROOT)})")
        return
    lock = pin_engine(Path(config.LLAMA_SERVER), engine_version())
    print(f"engine: pinned {lock['engine']} ({len(lock['files'])} files) -> {ENGINE_LOCK.relative_to(config.ROOT)}")


def init(reset_users: bool) -> None:
    config.ensure_dirs()
    pin(force=False)
    created = keystore.create_keys()
    print(f"keys: {'created ' + ', '.join(created) if created else 'already present'} "
          f"(Keychain service '{config.KEYCHAIN_SERVICE}')")
    dek = keystore.get_key("document-dek")
    docs = [parse_seed(p) for p in sorted(config.SEED_DIR.glob("DOC-*.md"))]
    for stale in config.DOC_STORE.glob("DOC-*.json"):  # documents no longer in the seed set
        if stale.stem not in {d.id for d in docs}:
            stale.unlink()
    for doc in docs:
        out = encrypt_document(doc, dek, config.DOC_STORE)
        owner = f" owner {doc.subject}" if doc.subject else ""
        print(f"encrypted {doc.id} [{doc.classification:12s}]{owner} -> {out.relative_to(config.ROOT)}")
    if config.USERS_FILE.exists() and not reset_users:
        print("users: already present (use --reset-users to set new passwords)")
        return
    users = []
    for u in DEMO_USERS:
        while True:
            pw = getpass.getpass(f"password for '{u['username']}' ({u['role']}, min 12 chars): ")
            if len(pw) >= 12 and pw == getpass.getpass("  repeat: "):
                break
            print("  passwords must match and be at least 12 characters")
        users.append({**u, "password": pw})
    UserStore.write(config.USERS_FILE, users)
    print(f"users: {len(users)} created with Argon2id hashes -> {config.USERS_FILE.relative_to(config.ROOT)}")


def verify_audit(anchor: str | None = None) -> int:
    key = keystore.get_key("audit-hmac")
    res = verify_chain(config.AUDIT_FILE, key)
    print(res)
    if not anchor:
        return 0 if res["valid"] else 1
    try:
        check = check_anchor(config.AUDIT_FILE, key, parse_anchor(anchor))
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    print(f"anchor: {'matches the log' if check['ok'] else 'FAILED: ' + check['reason']}")
    return 0 if res["valid"] and check["ok"] else 1


def audit_anchor() -> int:
    res = verify_chain(config.AUDIT_FILE, keystore.get_key("audit-hmac"))
    if not res["valid"] or not res["head"]:
        print("no anchor: the audit log is " + ("empty" if res["valid"] else f"broken at line {res['broken_at_line']}"),
              file=sys.stderr)
        return 1
    print(format_anchor(res["head"]))
    print("Store this value outside this machine (ticket, e-mail, WORM store). Later: "
          "python -m app.cli verify-audit --anchor <value>", file=sys.stderr)
    return 0


def destroy() -> None:
    if input(f"delete {config.STATE_DIR} and Keychain keys? type 'yes': ") != "yes":
        return
    shutil.rmtree(config.STATE_DIR, ignore_errors=True)
    keystore.delete_keys()
    print("runtime state and keys deleted")


def main() -> int:
    ap = argparse.ArgumentParser(prog="app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init")
    p.add_argument("--reset-users", action="store_true")
    p = sub.add_parser("verify-audit")
    p.add_argument("--anchor", help="a value printed by audit-anchor")
    sub.add_parser("audit-anchor")
    sub.add_parser("destroy")
    sub.add_parser("pin-engine", help="re-pin llama.cpp after reviewing an upgrade")
    a = ap.parse_args()
    if a.cmd == "init":
        init(a.reset_users)
    elif a.cmd == "verify-audit":
        return verify_audit(a.anchor)
    elif a.cmd == "audit-anchor":
        return audit_anchor()
    elif a.cmd == "destroy":
        destroy()
    elif a.cmd == "pin-engine":
        pin(force=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
