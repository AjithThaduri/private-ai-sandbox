"""Local inference: llama.cpp `llama-server` as a child process.

* Started by the application, therefore inside the same Seatbelt sandbox.
* Listens on a Unix-domain socket in RUN_DIR (no TCP port at all).
* Per-start random API key (file 0600, deleted once the server is up).
* --offline: never fetches models; the model path is local and hash-verified.
* --no-webui / --no-slots / --no-cache-idle-slots: no built-in chat UI, no
  slot-inspection endpoint that could reveal prompts, no idle prompt caching.
* No remote fallback exists in this code: if the local model is unavailable
  the request fails with ModelUnavailableError.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path

import httpx

from app import config

LLM_LOG_MAX_BYTES = 5 * 1024 * 1024  # checked at each start; llama-server runs with --log-disable


class ModelUnavailableError(RuntimeError):
    """The local model is not running or did not answer. There is no fallback."""


class LocalLLM:
    # Shown on the Sandbox screen; see the module docstring for what each one closes.
    SECURITY_FLAGS = ("--offline", "--no-webui", "--no-slots", "--no-cache-idle-slots")

    def __init__(self, model_path: Path, log_file: Path, launcher: Sequence[str] = ()):
        """`launcher` prefixes the command, e.g. scripts/sandbox-run.sh when started from outside
        the sandbox (scripts/model_eval.py). The service itself is already sandboxed and passes none."""
        self.model_path = model_path
        self.log_file = log_file
        self.launcher = tuple(launcher)
        self.proc: subprocess.Popen | None = None
        self._client: httpx.Client | None = None

    # -- lifecycle --------------------------------------------------------
    def start(self, timeout_s: float = 180) -> None:
        """Start llama-server and wait until it answers. On failure nothing is left running."""
        sock, keyfile = config.LLM_SOCKET, config.LLM_KEY_FILE
        sock.unlink(missing_ok=True)
        key = secrets.token_urlsafe(32)
        cmd = [*self.launcher, config.LLAMA_SERVER, "-m", str(self.model_path), "--host", str(sock), *self.SECURITY_FLAGS,
               "--api-key-file", str(keyfile), "-c", "8192", "-np", "1", "-ngl", "99",
               "--reasoning", "off", "--log-disable"]
        try:
            fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(key + "\n")
            if self.log_file.exists() and self.log_file.stat().st_size > LLM_LOG_MAX_BYTES:
                self.log_file.replace(self.log_file.with_suffix(".log.1"))  # keep one previous copy
            self.log_file.touch(mode=0o600, exist_ok=True)
            os.chmod(self.log_file, 0o600)
            with self.log_file.open("ab") as log:  # the child keeps its own copy of the handle
                self.proc = subprocess.Popen(cmd, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
            self._client = httpx.Client(transport=httpx.HTTPTransport(uds=str(sock)), base_url="http://llm",
                                        headers={"Authorization": f"Bearer {key}"}, timeout=120)
            self._wait_until_ready(self.proc, self._client, timeout_s)
        except OSError as e:
            self.stop()
            raise ModelUnavailableError(f"llama-server could not be started ({type(e).__name__})") from None
        except BaseException:  # not ready, Ctrl-C, shutdown: never leave an orphaned server
            self.stop()
            raise
        finally:
            keyfile.unlink(missing_ok=True)  # the key now lives only in the two processes' memory

    @staticmethod
    def _wait_until_ready(proc: subprocess.Popen, client: httpx.Client, timeout_s: float) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise ModelUnavailableError(f"llama-server exited with code {proc.returncode}")
            try:
                if client.get("/health").status_code == 200:
                    return
            except httpx.TransportError:
                pass
            time.sleep(0.5)
        raise ModelUnavailableError("llama-server did not become ready")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self._client:
            self._client.close()
            self._client = None
        config.LLM_SOCKET.unlink(missing_ok=True)

    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.proc and self.proc.poll() is None else None

    # -- inference --------------------------------------------------------
    def chat(self, messages: list[dict], max_tokens: int = config.MAX_TOKENS) -> tuple[str, dict]:
        if not self._client or not self.pid:
            raise ModelUnavailableError("local model is not running")
        try:
            r = self._client.post("/v1/chat/completions", json={
                "messages": messages, "temperature": 0, "top_p": 1, "seed": 7,
                "max_tokens": max_tokens, "cache_prompt": False})
            r.raise_for_status()
            body = r.json()
            text = body["choices"][0]["message"]["content"]
            if not isinstance(text, str):
                raise TypeError("content is not text")
            timings = body.get("timings", {})
            return text.strip(), timings if isinstance(timings, dict) else {}
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError):
            raise ModelUnavailableError("local model request failed or returned an unexpected response") from None
