"""Request boundary: applied to every request before any route runs."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError

from app import config
from app.security.audit import REQUEST_CLIENT
from app.web.common import HALTED, current_user, error, new_request_id, who

if TYPE_CHECKING:
    from app.runtime import Runtime

log = logging.getLogger(__name__)

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")

HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=()",
}


def install(app: FastAPI, rt: Runtime) -> None:
    def refusal(request: Request) -> Response | None:
        # DNS-rebinding defence: only loopback host names are served.
        if request.headers.get("host", "") not in config.ALLOWED_HOSTS:
            return error("invalid host", 400)
        # Bounded bodies: a question is at most 500 characters, so nothing larger is ever read.
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            length = request.headers.get("content-length", "0")
            if "transfer-encoding" in request.headers or not length.isdigit():
                return error("a request body needs a Content-Length", 411)  # no unbounded (chunked) bodies
            if int(length) > config.MAX_BODY_BYTES:
                return error("request too large", 413)
        # Once confinement cannot be shown, nothing is served.
        if rt.halted:
            return error(HALTED, 503)
        # Cross-site request defence (in addition to SameSite=Strict cookies).
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD") and origin is not None and origin not in config.ALLOWED_ORIGINS:
            return error("invalid origin", 403)
        return None

    @app.middleware("http")
    async def boundary(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        # every audit event raised while handling this request records who sent it
        REQUEST_CLIENT.set((request.client.host if request.client else None,
                            request.headers.get("user-agent", "")[:200] or None))
        try:
            response = refusal(request) or await call_next(request)
        except Exception as exc:  # noqa: BLE001 - an unexpected error still gets a plain, header-protected 500
            log.error("unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
            response = error("internal error", 500)
        response.headers.update(HEADERS)  # on every response, refusals included
        return response

    @app.exception_handler(RequestValidationError)
    async def rejected(request: Request, exc: RequestValidationError):
        # Malformed requests (e.g. a 'role' field) are audited with field names only, never values.
        fields = sorted({".".join(str(x) for x in e.get("loc", ())[1:]) or "body" for e in exc.errors()})
        user = current_user(rt, request)
        record = rt.audit.record if user else rt.audit.record_unauthenticated
        record("REQUEST_REJECTED", **who(user), access_decision="DENIED", status="INVALID_REQUEST",
               request_id=new_request_id(), detail=f"{request.method} {request.url.path} fields={fields}")
        return error("invalid request", 422, fields=fields)
