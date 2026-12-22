"""Startup: build the runtime, refusing to start unless every check passes.

Start order (each step fails closed with its own exit code):
  1. confinement   the process proves it is sandboxed (network, files, IPC)   exit 2
  2. engine        llama.cpp matches the fingerprint recorded at `make init`  exit 4
  3. model         the model file matches a hash pinned in app/config.py      exit 5
  4. documents     keys from the Keychain, accounts; documents decrypted in
                   memory and indexed                                         exit 6
  5. audit         the existing audit chain verifies                          exit 3
  6. model server  llama-server starts on a private Unix socket               exit 7

While running, `watchdog` repeats step 1 periodically (Runtime.recheck) and
halts the service if confinement can no longer be shown.
"""

from __future__ import annotations

import logging
import sys
import threading
import time
from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import NoReturn, Protocol

from app import config
from app.documents.retrieval import Index
from app.documents.storage import Document, IntegrityError, load_documents
from app.llm.inference import LocalLLM, ModelUnavailableError
from app.llm.integrity import (EngineIntegrityError, EnginePin, ModelInfo, ModelIntegrityError, verify_engine,
                               verify_model)
from app.security import attestation, keystore
from app.security.attestation import Attestation
from app.security.audit import AuditLog, verify_chain
from app.security.auth import AccountsUnavailableError, SessionStore, UserStore

log = logging.getLogger("pas")


class LLM(Protocol):
    """What the rest of the app needs from the model process (LocalLLM, or a test double)."""

    @property
    def pid(self) -> int | None: ...
    def chat(self, messages: list[dict], max_tokens: int = ...) -> tuple[str, dict]: ...
    def stop(self) -> None: ...


@dataclass
class Runtime:
    docs: list[Document]
    index: Index
    users: UserStore
    sessions: SessionStore
    audit: AuditLog
    audit_key: bytes
    llm: LLM
    model: ModelInfo
    startup_check: Attestation
    last_check: Attestation | None = None  # most recent: startup, watchdog or on demand
    engine: EnginePin | None = None
    history: dict[str, deque[dict]] = field(default_factory=lambda: defaultdict(lambda: deque(maxlen=config.HISTORY_PER_USER)))
    halted: str | None = None  # reason, once confinement can no longer be shown
    _halt_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def recheck(self) -> Attestation | None:
        """Re-run the confinement probes now and check that the model is still sandboxed.

        Used by the watchdog and by the on-demand check. Halts the service on any
        gap, and also when the check itself cannot run (returning None).
        """
        try:
            att = attestation.run()
            pid = self.llm.pid  # None when the model is down: requests then fail with 503 anyway
            model_escaped = bool(pid) and not attestation.sandbox_check(pid)
        except Exception as exc:  # noqa: BLE001 - a check that cannot run is a failed check
            log.error("attestation error: %s", type(exc).__name__)
            self.halt("re-attestation could not run")
            return None
        self.last_check = att
        if not attestation.confinement_ok(att):
            self.halt("attestation failed: a probe was not blocked")
        elif model_escaped:
            self.halt("model process is no longer sandboxed")
        return att

    def halt(self, reason: str) -> None:
        """Stop serving for good: stop the model first, then record why."""
        with self._halt_lock:  # the watchdog and an on-demand check may race
            if self.halted:
                return
            self.halted = reason
        log.critical("HALTED: %s; all requests now refused", reason)
        self.llm.stop()
        self.audit.record("CONFINEMENT_LOST", status="HALTED", access_decision="DENIED", detail=reason)


def refuse(code: int, reason: str, lines: Sequence[str] = ()) -> NoReturn:
    log.critical("refusing to start: %s", reason)
    print(f"REFUSING TO START: {reason}", file=sys.stderr)
    for line in lines:
        print(f"  {line}", file=sys.stderr)
    raise SystemExit(code)


def build_runtime() -> Runtime:
    # 1. confinement
    att = attestation.run()
    if not attestation.confinement_ok(att):
        refuse(2, "this process is not confined (network egress or filesystem).",
               [f"{p['probe']:32s} {p['outcome']}" for p in att["probes"] + att["filesystem"]]
               + [f"kernel sandboxed: {att['kernel_sandboxed']}  (start with scripts/start.sh)"])
    log.info("attestation passed: kernel sandbox active, all egress and filesystem probes blocked")

    # 2. engine
    try:
        engine = verify_engine(Path(config.LLAMA_SERVER))
    except EngineIntegrityError as e:
        refuse(4, f"inference engine integrity: {e}")
    log.info("engine verified: %s (%d pinned files)", engine["engine"], engine["files"])

    # 3. model
    try:
        model, model_path = verify_model(engine["engine"])
    except ModelIntegrityError as e:
        refuse(5, f"model integrity: {e}")
    log.info("model verified: %s sha256=%s", model.file, model.sha256[:16])

    # 4. keys, accounts and documents
    try:
        dek, audit_key = keystore.get_key("document-dek"), keystore.get_key("audit-hmac")
        users = UserStore(config.USERS_FILE)
        docs = load_documents(dek)
    except (keystore.KeyUnavailableError, AccountsUnavailableError, IntegrityError) as e:
        refuse(6, f"{e} (run `make init`)")
    index = Index(docs)
    log.info("documents decrypted in memory and indexed: %d", len(docs))

    # 5. audit
    chain = verify_chain(config.AUDIT_FILE, audit_key)
    if not chain["valid"]:
        refuse(3, f"audit log integrity failure at line {chain['broken_at_line']}: {chain['reason']}")
    audit = AuditLog(config.AUDIT_FILE, audit_key)

    # 6. model server
    llm = LocalLLM(model_path, config.LOG_DIR / "llm.log")
    try:
        llm.start()
    except ModelUnavailableError as e:
        refuse(7, f"local model: {e}")
    log.info("local model ready: %s via %s (pid %s, unix socket)", model.name, model.engine, llm.pid)

    try:
        audit.record("STARTUP", status="SUCCESS", model=model.name,
                     detail=f"sandboxed={att['kernel_sandboxed']} egress_blocked={att['egress_blocked']} "
                            f"model_sha256={model.sha256[:16]} documents={len(docs)} audit_records={chain['records']}")
    except BaseException:
        llm.stop()  # never leave the model process behind
        raise
    return Runtime(docs=docs, index=index, users=users, sessions=SessionStore(),
                   audit=audit, audit_key=audit_key, llm=llm, model=model, startup_check=att, last_check=att,
                   engine=engine)


def watchdog(rt: Runtime) -> None:
    """Re-run the confinement checks every ATTEST_INTERVAL_S seconds (each run takes about 1 ms)."""
    while not rt.halted:
        time.sleep(config.ATTEST_INTERVAL_S)
        rt.recheck()
