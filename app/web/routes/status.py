"""Runtime status: the sandbox boundary, the model, and health."""

from __future__ import annotations

import time

from typing import TYPE_CHECKING

from fastapi import APIRouter, Request

from app import config
from app.llm.inference import LocalLLM
from app.security import attestation
from app.web.common import HALTED, current_user, error, unauthenticated

if TYPE_CHECKING:
    from app.runtime import Runtime


RECHECK_MIN_S = 5  # the watchdog re-checks every 30 s regardless


def build(rt: Runtime) -> APIRouter:
    r = APIRouter()

    @r.get("/api/boundary")
    def boundary():
        # Public summary for the sign-in screen: booleans and counts only.
        # (Once halted, the middleware answers 503 before this runs.)
        att = rt.last_check or rt.startup_check
        probes = att["probes"] + att["filesystem"]
        return {"sealed": attestation.confinement_ok(att),
                "probes_blocked": sum(p["blocked"] for p in probes), "probes_total": len(probes),
                "checked_at": att["checked_at"], "interval_s": config.ATTEST_INTERVAL_S}

    last_run = [0.0]

    @r.get("/api/security")
    def security(request: Request):
        if not current_user(rt, request):
            return unauthenticated(rt, request, "SECURITY_VIEW")
        # re-run now, from this process (halts the service on any gap); at most once per
        # RECHECK_MIN_S, so the endpoint cannot be used to keep the probes running flat out
        fresh = time.monotonic() - last_run[0] >= RECHECK_MIN_S or rt.last_check is None
        if fresh:
            last_run[0] = time.monotonic()
        live = rt.recheck() if fresh else rt.last_check
        if rt.halted:
            return error(HALTED, 503)
        return {"startup": rt.startup_check, "live": live,
                "llm": {"pid": rt.llm.pid, "kernel_sandboxed": bool(rt.llm.pid and attestation.sandbox_check(rt.llm.pid)),
                        "transport": "unix socket (no TCP port)", "flags": list(LocalLLM.SECURITY_FLAGS)},
                "model": {"name": rt.model.name, "file": rt.model.file, "sha256": rt.model.sha256,
                          "source": rt.model.source, "revision": rt.model.revision, "license": rt.model.license,
                          "engine": rt.model.engine, "integrity": "verified at startup", "engine_pin": rt.engine},
                "listen": f"{config.HOST}:{config.PORT}",
                "reattestation_interval_s": config.ATTEST_INTERVAL_S}

    @r.get("/api/health")
    def health():
        return {"status": "ok"}

    return r
