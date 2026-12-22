"""Small helpers shared by the route modules."""

from __future__ import annotations

import secrets
import time
from datetime import datetime
from typing import TYPE_CHECKING

from fastapi import Request
from fastapi.responses import JSONResponse

from app.pipeline import NO_MASKS
from app.security.auth import User

if TYPE_CHECKING:
    from app.runtime import Runtime

COOKIE = "pas_session"
HALTED = "service halted: runtime confinement could no longer be verified"


def new_request_id() -> str:
    return f"REQ-{datetime.now().strftime('%H%M%S')}-{secrets.token_hex(3)}"


def ms(t0: float) -> int:
    return int((time.perf_counter() - t0) * 1000)


def current_user(rt: Runtime, request: Request) -> User | None:
    return rt.sessions.get(request.cookies.get(COOKIE))


def who(user: User | None) -> dict:
    return dict(user_id=user.user_id, username=user.username, role=user.role) if user else {}


def error(message: str, http_status: int, headers: dict[str, str] | None = None, **extra) -> JSONResponse:
    return JSONResponse({"error": message, **extra}, status_code=http_status, headers=headers)


def record_query(rt: Runtime, *, signed_in: bool = True, **fields) -> None:
    """A DOCUMENT_QUERY event always names the model and the masking counts."""
    record = rt.audit.record if signed_in else rt.audit.record_unauthenticated
    record("DOCUMENT_QUERY", **{"sensitive_values_masked": NO_MASKS, "model": rt.model.name,
                                "latency_ms": 0, **fields})


def unauthenticated(rt: Runtime, request: Request, action: str) -> JSONResponse:
    detail = f"{request.method} {request.url.path}"
    if action == "DOCUMENT_QUERY":
        record_query(rt, signed_in=False, request_id=new_request_id(), access_decision="DENIED",
                     status="UNAUTHENTICATED", detail=detail)
    else:
        rt.audit.record_unauthenticated(action, access_decision="DENIED", status="UNAUTHENTICATED",
                                        request_id=new_request_id(), detail=detail)
    return error("authentication required", 401)
