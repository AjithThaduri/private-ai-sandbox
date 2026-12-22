"""Application logging: one local file (mode 0600) and the console.

Questions, answers and document text are never logged. As a safety net every
record (message and traceback) is masked before it is written; if masking
fails, a fixed placeholder is written instead (fail closed). There is no
remote log shipping.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
from pathlib import Path

from app.security import privacy


class MaskingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
            if record.exc_info:
                msg += "\n" + logging.Formatter().formatException(record.exc_info)
                record.exc_info = None
                record.exc_text = None
            record.msg = privacy.sanitise(msg).text
        except Exception:  # noqa: BLE001 - drop the record's text rather than log it unmasked
            record.msg = "[log record suppressed: masking failed]"
        record.args = ()
        return True


def configure(log_dir: Path) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / "app.log"
    path.touch(mode=0o600, exist_ok=True)  # created private, never briefly world-readable
    os.chmod(path, 0o600)
    # bounded on disk: 4 x 5 MB at most (the folder is mode 0700, so rotated files stay private)
    handler = logging.handlers.RotatingFileHandler(path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(MaskingFilter())
    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    console.addFilter(MaskingFilter())
    root = logging.getLogger()
    root.handlers[:] = [handler, console]
    root.setLevel(logging.INFO)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers[:] = []
        lg.propagate = True
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
