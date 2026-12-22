"""Private AI Sandbox: entry point.

Start with scripts/start.sh, which runs this module inside the sandbox.

  app/runtime.py    startup checks and the running state
  app/pipeline.py   what happens to a question, step by step
  app/web/          HTTP boundary, routes and the UI
  app/security/     sandbox attestation, identity, policy, masking, audit, keys
  app/documents/    encrypted store and authorised search
  app/llm/          local model process, integrity pinning, prompt
"""

from __future__ import annotations

import logging
import threading

import uvicorn

from app import config, logging_setup
from app.runtime import build_runtime, watchdog
from app.web.server import create_app

log = logging.getLogger("pas")


def main() -> None:
    config.ensure_dirs()
    logging_setup.configure(config.LOG_DIR)
    rt = build_runtime()
    threading.Thread(target=watchdog, args=(rt,), name="attestation-watchdog", daemon=True).start()
    stopped = threading.Event()

    def shutdown() -> None:
        if stopped.is_set():
            return
        stopped.set()
        rt.llm.stop()
        rt.audit.record("SHUTDOWN", status="SUCCESS")
        log.info("model stopped; shutdown audited")

    # uvicorn re-raises SIGTERM/SIGINT after its graceful shutdown, so `finally`
    # alone would not run on a signal: the app's lifespan hook stops the model.
    # `finally` covers uvicorn failing to start.
    try:
        uvicorn.run(create_app(rt, on_shutdown=shutdown), host=config.HOST, port=config.PORT, log_config=None,
                    server_header=False, date_header=False)
    finally:
        shutdown()


if __name__ == "__main__":
    main()
