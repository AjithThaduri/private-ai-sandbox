"""The audit trail, for the auditor role only: view and CSV export."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import TYPE_CHECKING

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app.security import policy
from app.security.audit import EVENT_FIELDS, format_anchor, verify_chain
from app.web.common import current_user, error, new_request_id, unauthenticated, who

if TYPE_CHECKING:
    from app.runtime import Runtime

MAX_EVENTS = 200  # newest first; the full log stays on disk
MAX_FLAGGED = 100  # older flagged events always included, so a flood of other events cannot push them out of view
FLAGGED = frozenset({"REFUSED_OTHERS_DATA"})
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")  # a spreadsheet would evaluate a cell starting with these
CSV_COLUMNS = ["event_id", "timestamp", "action", *EVENT_FIELDS, "prev_hmac", "hmac"]


def _cell(v: object) -> object:
    """A CSV cell, neutralised against formula injection (a caller controls e.g. the user agent)."""
    if isinstance(v, list):
        v = ";".join(map(str, v))
    elif isinstance(v, dict):
        v = " ".join(f"{a}={b}" for a, b in v.items())
    return "'" + v if isinstance(v, str) and v.startswith(FORMULA_START) else v


def build(rt: Runtime) -> APIRouter:
    r = APIRouter()

    def authorise(request: Request, action: str):
        """The signed-in auditor, or the refusal to return. Every attempt is audited."""
        user = current_user(rt, request)
        if not user:
            return None, unauthenticated(rt, request, action)
        allowed = policy.can(user.role, "view_audit")
        rt.audit.record(action, **who(user), request_id=new_request_id(),
                        access_decision="ALLOWED" if allowed else "DENIED",
                        status="SUCCESS" if allowed else "FORBIDDEN_FOR_ROLE")
        if not allowed:
            return None, error("The audit trail is available to auditors only.", 403)
        return user, None

    @r.get("/api/audit")
    def audit(request: Request, limit: int = MAX_EVENTS):
        _, refused = authorise(request, "AUDIT_VIEW")
        if refused:
            return refused
        integrity = verify_chain(rt.audit.path, rt.audit_key)
        events = rt.audit.tail(None)
        n = max(1, min(limit, MAX_EVENTS))
        older_flagged = [e for e in events[n:] if e.get("status") in FLAGGED][:MAX_FLAGGED]
        return {"integrity": integrity, "anchor": format_anchor(integrity["head"]) if integrity["head"] else None,
                "events": events[:n] + older_flagged}

    @r.get("/api/audit/export")
    def export(request: Request):
        """The whole trail as CSV, oldest first (the same masked fields as the view)."""
        _, refused = authorise(request, "AUDIT_EXPORT")
        if refused:
            return refused
        out = io.StringIO()
        w = csv.DictWriter(out, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        w.writeheader()
        for ev in reversed(rt.audit.tail(None)):
            w.writerow({k: _cell(v) for k, v in ev.items()})
        name = f"audit-trail-{datetime.now().strftime('%Y%m%d-%H%M%S')}.csv"
        return Response(out.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    return r
