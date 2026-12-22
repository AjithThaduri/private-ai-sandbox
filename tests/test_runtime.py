"""Startup refuses on any failed check; the watchdog halts on lost confinement."""

import secrets
import threading

import pytest

from app import config, runtime
from app.documents.storage import IntegrityError, parse_seed
from app.llm.inference import ModelUnavailableError
from app.llm.integrity import EngineIntegrityError, EnginePin, ModelIntegrityError
from app.security import attestation, keystore
from app.security.auth import UserStore
from helpers import CONFINED, MODEL

LEAKY = {**CONFINED, "egress_blocked": False}
ENGINE = EnginePin(engine="llama.cpp test", files=1, pinned_at="2026-12-20")
KEY = secrets.token_bytes(32)


def _raise(exc):
    def fn(*_args, **_kwargs):
        raise exc
    return fn


class StubLLM:
    """Stands in for LocalLLM: starts instantly, as process 4242."""

    pid = 4242

    def __init__(self, *_args):
        pass

    def start(self):
        pass

    def stop(self):
        pass


@pytest.fixture()
def startup(monkeypatch, tmp_path):
    """Every startup step succeeds; a test then breaks exactly one of them."""
    monkeypatch.setattr(attestation, "run", lambda: CONFINED)
    monkeypatch.setattr(runtime, "verify_engine", lambda _binary: ENGINE)
    monkeypatch.setattr(runtime, "verify_model", lambda _engine: (MODEL, tmp_path / "test.gguf"))
    monkeypatch.setattr(keystore, "get_key", lambda _name: KEY)
    monkeypatch.setattr(runtime, "UserStore", lambda _path: object())
    monkeypatch.setattr(runtime, "load_documents", lambda _key: [parse_seed(p) for p in config.SEED_DIR.glob("DOC-*.md")])
    monkeypatch.setattr(config, "AUDIT_FILE", tmp_path / "audit.jsonl")
    monkeypatch.setattr(runtime, "LocalLLM", StubLLM)
    return monkeypatch


def _refused(capsys) -> int:
    with pytest.raises(SystemExit) as exc:
        runtime.build_runtime()
    assert "REFUSING TO START" in capsys.readouterr().err
    return exc.value.code


def test_startup_succeeds_and_is_audited(startup):
    rt = runtime.build_runtime()
    assert rt.engine == ENGINE and rt.model == MODEL and not rt.halted
    assert '"action": "STARTUP"' in config.AUDIT_FILE.read_text()


@pytest.mark.parametrize("target,attr,value,code", [
    (attestation, "run", lambda: LEAKY, 2),
    (runtime, "verify_engine", _raise(EngineIntegrityError("changed")), 4),
    (runtime, "verify_model", _raise(ModelIntegrityError("bad hash")), 5),
    (keystore, "get_key", _raise(keystore.KeyUnavailableError("no key")), 6),
    (runtime, "load_documents", _raise(IntegrityError("tampered")), 6),
], ids=["not-confined", "engine", "model", "keys", "documents"])
def test_startup_refuses_with_a_distinct_exit_code(startup, capsys, target, attr, value, code):
    startup.setattr(target, attr, value)
    assert _refused(capsys) == code


def test_missing_accounts_refuse_startup(startup, capsys, tmp_path):
    startup.setattr(runtime, "UserStore", UserStore)  # the real store, on a missing file
    startup.setattr(config, "USERS_FILE", tmp_path / "missing.json")
    assert _refused(capsys) == 6


def test_broken_audit_chain_refuses_startup(startup, capsys):
    config.AUDIT_FILE.write_text("{not json\n")
    assert _refused(capsys) == 3


def test_model_server_failure_refuses_startup(startup, capsys):
    startup.setattr(StubLLM, "start", _raise(ModelUnavailableError("did not start")))
    assert _refused(capsys) == 7


def _watch(rt):
    """Run the watchdog, failing (not hanging) if it does not halt."""
    t = threading.Thread(target=runtime.watchdog, args=(rt,), daemon=True)
    t.start()
    t.join(timeout=5)
    assert not t.is_alive(), "watchdog did not halt"


def test_watchdog_halts_and_stops_the_model_when_a_probe_gets_through(rt, monkeypatch):
    monkeypatch.setattr(config, "ATTEST_INTERVAL_S", 0)
    monkeypatch.setattr(attestation, "run", lambda: LEAKY)
    _watch(rt)
    assert rt.halted and rt.llm.stopped
    assert '"action": "CONFINEMENT_LOST"' in rt.audit.path.read_text()


def test_watchdog_halts_when_the_model_leaves_the_sandbox(rt, monkeypatch):
    monkeypatch.setattr(config, "ATTEST_INTERVAL_S", 0)
    monkeypatch.setattr(attestation, "run", lambda: CONFINED)
    monkeypatch.setattr(attestation, "sandbox_check", lambda _pid: False)
    rt.llm.pid = 4242
    _watch(rt)
    assert rt.halted == "model process is no longer sandboxed"


def test_watchdog_treats_a_check_that_cannot_run_as_failed(rt, monkeypatch):
    monkeypatch.setattr(config, "ATTEST_INTERVAL_S", 0)
    monkeypatch.setattr(attestation, "run", _raise(OSError("probe error")))
    _watch(rt)
    assert rt.halted == "re-attestation could not run"


def test_halt_stops_the_model_and_is_recorded_once(rt):
    rt.halt("first")
    rt.halt("second")
    assert rt.halted == "first" and rt.llm.stopped
    assert rt.audit.path.read_text().count("CONFINEMENT_LOST") == 1


def test_concurrent_halts_are_recorded_once(rt):
    threads = [threading.Thread(target=rt.halt, args=(f"reason {i}",)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert rt.audit.path.read_text().count("CONFINEMENT_LOST") == 1
