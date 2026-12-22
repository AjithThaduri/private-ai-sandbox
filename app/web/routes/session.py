"""Sign in, sign out, and who am I."""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from app import config
from app.documents.storage import CLASSIFICATIONS
from app.security import policy
from app.security.auth import User
from app.web.common import COOKIE, current_user, error, who

if TYPE_CHECKING:
    from app.runtime import Runtime


def _note(user: User, classification: str, docs: list) -> str | None:
    """A plain-language limit on what the user sees in personal records."""
    if classification != "RESTRICTED" or not docs:
        return None
    if all(policy.owns(user, d) for d in docs):
        return "Your own record only"
    reports = sorted(d.title.removeprefix("Employee Record: ") for d in docs if not policy.owns(user, d))
    return (f"Your record and your direct reports' ({', '.join(reports)}). "
            "Their bank, PAN, Aadhaar, phone and health details are hidden")


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")  # unexpected fields such as "role" are rejected
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


def build(rt: Runtime) -> APIRouter:
    r = APIRouter()

    def profile(user: User) -> dict:
        # Titles only of documents this user may read: others are not disclosed.
        readable = [d for d in rt.docs if policy.may_read(user, d)]
        access = []
        for c in CLASSIFICATIONS:
            docs = [d for d in readable if d.classification == c]
            access.append({"classification": c, "readable": bool(docs),
                           "documents": sorted(d.title for d in docs), "note": _note(user, c, docs)})
        return {"user_id": user.user_id, "username": user.username, "display_name": user.display_name,
                "role": user.role, "employee_id": user.employee_id,
                "permissions": sorted(policy.actions(user.role)), "access": access,
                "model": {"name": rt.model.name, "engine": rt.model.engine},
                "max_question_chars": config.MAX_QUESTION_CHARS}

    @r.post("/api/login")
    def login(body: LoginIn):
        uname = body.username.strip().lower()
        # Unknown usernames are not logged verbatim: a password typed into the
        # username box must never reach the audit log.
        name = uname if rt.users.exists(uname) else "unknown-username"
        if not rt.sessions.try_attempt(uname):
            rt.audit.record_unauthenticated("LOGIN", username=name, access_decision="DENIED", status="LOCKED_OUT")
            return error("Too many attempts. Try again in a few minutes.", 429)
        user = rt.users.authenticate(uname, body.password)
        if not user:
            rt.audit.record_unauthenticated("LOGIN", username=name, access_decision="DENIED",
                                            status="INVALID_CREDENTIALS")
            return error("Wrong username or password.", 401)
        rt.sessions.clear_failures(uname)
        token = rt.sessions.create(user)
        rt.audit.record("LOGIN", **who(user), access_decision="ALLOWED", status="SUCCESS")
        resp = JSONResponse(profile(user))
        resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/", max_age=config.SESSION_TTL_S)
        return resp

    @r.post("/api/logout")
    def logout(request: Request):
        user = current_user(rt, request)
        rt.sessions.revoke(request.cookies.get(COOKIE))
        if user:
            rt.audit.record("LOGOUT", **who(user), status="SUCCESS")
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, path="/")
        return resp

    @r.get("/api/me")
    def me(request: Request):
        user = current_user(rt, request)
        return profile(user) if user else error("authentication required", 401)

    return r
