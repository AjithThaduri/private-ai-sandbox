"""Ask a question, and see or clear your own recent conversations (held in memory only)."""

from __future__ import annotations

import time
from collections import deque
from dataclasses import asdict
from datetime import datetime
from typing import TYPE_CHECKING

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from app import config, pipeline
from app.security import policy
from app.security.limits import QuestionLimiter, RateLimited
from app.web.common import current_user, error, ms, new_request_id, record_query, unauthenticated, who

if TYPE_CHECKING:
    from app.runtime import Runtime


# HTTP status for a refused question; answered ones (including "not found") are 200.
REFUSAL_HTTP: dict[str, int] = {"REFUSED_OTHERS_DATA": 403, "BLOCKED_PRIVACY_FAILURE": 503,
                                "MODEL_UNAVAILABLE": 503, "BLOCKED_ACCESS_VIOLATION": 500, "ERROR": 500}


CONVERSATION_ID = r"^[a-z0-9-]{7,40}$"


class AskIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=1, max_length=config.MAX_QUESTION_CHARS)
    # Groups answers into conversations in the UI; each question is still answered on its own.
    conversation_id: str = Field(default="default", pattern=CONVERSATION_ID)


def build(rt: Runtime) -> APIRouter:
    r = APIRouter()
    limiter = QuestionLimiter()

    @r.post("/api/ask")
    def ask(body: AskIn, request: Request):
        t0, rid = time.perf_counter(), new_request_id()
        user = current_user(rt, request)
        if not user:
            return unauthenticated(rt, request, "DOCUMENT_QUERY")
        if not policy.can(user.role, "query_documents"):
            record_query(rt, **who(user), request_id=rid, access_decision="DENIED",
                         status="FORBIDDEN_FOR_ROLE", latency_ms=ms(t0))
            return error("Your role cannot query documents.", 403, request_id=rid)

        try:
            with limiter.slot(user.user_id):
                out = pipeline.answer(rt, user, body.question, rid)
        except RateLimited as limited:  # the model is not called
            record_query(rt, **who(user), request_id=rid, access_decision="DENIED", status="RATE_LIMITED",
                         detail=limited.reason, latency_ms=ms(t0))
            return error(f"Too many questions: {limited.reason}. Try again in {limited.retry_after_s} s.", 429,
                         headers={"Retry-After": str(limited.retry_after_s)}, request_id=rid, status="RATE_LIMITED",
                         retry_after_s=limited.retry_after_s)
        latency = ms(t0)
        record_query(rt, **who(user), request_id=rid, access_decision="DENIED" if out.denied else "ALLOWED",
                     status=out.status, document_ids=out.doc_ids, sensitive_values_masked=out.masks,
                     latency_ms=latency)
        trace = [asdict(s) for s in out.trace] + [
            {"name": "Audited", "state": "done",
             "detail": "Flagged for review: who asked and when, never the words" if out.denied
             else "Who asked and which documents, never the words"}]
        now = datetime.now().astimezone()
        result = {"request_id": rid, "status": out.status, "question": out.question, "trace": trace,
                  "latency_ms": latency, "time": now.strftime("%H:%M"),
                  "asked_at": now.isoformat(timespec="seconds"), "conversation_id": body.conversation_id}
        if out.error:
            rt.history[user.user_id].appendleft({**result, "error": out.error, "failed": True})
            return error(out.error, REFUSAL_HTTP[out.status], **result)
        result |= {"answer": out.answer, "sources": out.sources, "privacy": out.masks,
                   "model": {"name": rt.model.name, "engine": rt.model.engine, "tokens_per_s": out.tokens_per_s}}
        rt.history[user.user_id].appendleft(result)
        return result

    @r.get("/api/history")
    def history(request: Request):
        user = current_user(rt, request)
        if not user:
            return unauthenticated(rt, request, "HISTORY_VIEW")
        return {"user_id": user.user_id, "items": list(rt.history[user.user_id])}

    @r.delete("/api/history")
    def clear_history(request: Request, conversation: str | None = Query(default=None, pattern=CONVERSATION_ID)):
        """Forget one conversation, or all of this user's recent answers (held in memory only)."""
        user = current_user(rt, request)
        if not user:
            return unauthenticated(rt, request, "HISTORY_VIEW")
        mine = rt.history[user.user_id]
        if conversation is None:
            mine.clear()
        else:
            rt.history[user.user_id] = deque((x for x in mine if x.get("conversation_id") != conversation),
                                             maxlen=mine.maxlen)
        return {"ok": True}

    return r
