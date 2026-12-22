"""Model and engine integrity, and the model client's failure handling."""

import hashlib
import json
import re

import pytest

from app import config
from app.llm.inference import LocalLLM, ModelUnavailableError
from app.llm.integrity import EngineIntegrityError, ModelIntegrityError, verify_engine, verify_model


def _model_dir(tmp_path, data: bytes, sha256: str):
    mdir = tmp_path / "models"
    mdir.mkdir()
    (mdir / "m.gguf").write_bytes(data)
    (mdir / "MANIFEST.json").write_text(json.dumps({"name": "x", "file": "m.gguf", "sha256": sha256,
                                                    "source": "s", "revision": "r", "license": "l"}))
    return mdir


def test_model_hash_mismatch_refuses_to_load(tmp_path, monkeypatch):
    mdir = _model_dir(tmp_path, b"not the pinned model", "0" * 64)
    monkeypatch.setattr(config, "MODEL_DIR", mdir)
    with pytest.raises(ModelIntegrityError):
        verify_model("llama.cpp test", mdir / "MANIFEST.json")


def test_substituted_model_with_matching_manifest_is_rejected(tmp_path, monkeypatch):
    """Editing MANIFEST.json to match a different model file is not enough."""
    data = b"a different model"
    mdir = _model_dir(tmp_path, data, hashlib.sha256(data).hexdigest())
    monkeypatch.setattr(config, "MODEL_DIR", mdir)
    with pytest.raises(ModelIntegrityError, match="not pinned"):
        verify_model("llama.cpp test", mdir / "MANIFEST.json")


def test_unreadable_manifest_or_lock_fails_closed(tmp_path):
    (tmp_path / "MANIFEST.json").write_text("{not json")
    with pytest.raises(ModelIntegrityError, match="unreadable"):
        verify_model("llama.cpp test", tmp_path / "MANIFEST.json")
    (tmp_path / "ENGINE.lock.json").write_text('{"engine": "x"}')
    with pytest.raises(EngineIntegrityError, match="unreadable"):
        verify_engine(tmp_path / "llama-server", lock_file=tmp_path / "ENGINE.lock.json")


def test_engine_pin_detects_changed_or_added_libraries(tmp_path):
    binary, backends = tmp_path / "llama-server", tmp_path / "libexec"
    backends.mkdir()
    binary.write_bytes(b"engine v1")
    (backends / "libggml-metal.so").write_bytes(b"metal v1")
    files = {str(p.resolve()): hashlib.sha256(p.read_bytes()).hexdigest() for p in (binary, backends / "libggml-metal.so")}
    lock = tmp_path / "ENGINE.lock.json"
    lock.write_text(json.dumps({"engine": "test", "binary": str(binary.resolve()), "pinned_at": "t",
                                "backend_dirs": [str(backends)], "files": files}))
    assert verify_engine(binary, lock_file=lock)["files"] == 2
    (backends / "libggml-extra.so").write_bytes(b"injected")
    with pytest.raises(EngineIntegrityError, match="unpinned"):
        verify_engine(binary, lock_file=lock)
    (backends / "libggml-extra.so").unlink()
    binary.write_bytes(b"engine v2")
    with pytest.raises(EngineIntegrityError, match="changed"):
        verify_engine(binary, lock_file=lock)


def test_unpinned_engine_refuses(tmp_path):
    with pytest.raises(EngineIntegrityError, match="not pinned"):
        verify_engine(tmp_path / "llama-server", lock_file=tmp_path / "missing.json")


def test_malformed_model_response_is_treated_as_unavailable(tmp_path):
    class Resp:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"unexpected": "shape"}

    class Client:
        def post(self, *_args, **_kwargs):
            return Resp()

    class Proc:
        pid = 4242

        def poll(self):
            return None

    llm = LocalLLM(tmp_path / "m.gguf", tmp_path / "llm.log")
    llm._client, llm.proc = Client(), Proc()
    with pytest.raises(ModelUnavailableError):
        llm.chat([{"role": "user", "content": "x"}])


def test_failed_start_leaves_no_key_file_or_process(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LLAMA_SERVER", "/usr/bin/false")  # exits at once
    monkeypatch.setattr(config, "LLM_SOCKET", tmp_path / "llm.sock")
    monkeypatch.setattr(config, "LLM_KEY_FILE", tmp_path / "llm-api-key")
    llm = LocalLLM(tmp_path / "m.gguf", tmp_path / "llm.log")
    with pytest.raises(ModelUnavailableError, match="exited"):
        llm.start(timeout_s=10)
    assert not config.LLM_KEY_FILE.exists()
    assert llm.pid is None


def test_unlaunchable_server_is_reported_as_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LLAMA_SERVER", str(tmp_path / "missing-llama-server"))
    monkeypatch.setattr(config, "LLM_SOCKET", tmp_path / "llm.sock")
    monkeypatch.setattr(config, "LLM_KEY_FILE", tmp_path / "llm-api-key")
    with pytest.raises(ModelUnavailableError, match="could not be started"):
        LocalLLM(tmp_path / "m.gguf", tmp_path / "llm.log").start(timeout_s=10)
    assert not config.LLM_KEY_FILE.exists()


def test_fetch_script_and_code_pin_the_same_models():
    script = (config.ROOT / "scripts" / "fetch_model.sh").read_text()
    assert set(re.findall(r'SHA="([0-9a-f]{64})"', script)) == set(config.PINNED_MODEL_SHA256)
