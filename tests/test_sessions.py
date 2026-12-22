"""Session lifetime: an absolute limit and an idle timeout; an ended session is simply no session."""

import hashlib

import pytest

from app import config
from app.security import auth
from app.security.auth import SessionStore, User
from helpers import login

USER = User("USR-001", "employee", "employee", "Alex Morgan", "EMP-92841")


@pytest.fixture()
def now(monkeypatch):
    t = [1_000_000.0]
    monkeypatch.setattr(auth.time, "time", lambda: t[0])
    return t


def test_session_ends_after_the_idle_timeout(now):
    s = SessionStore(ttl_s=3600, idle_s=900)
    token = s.create(USER)
    now[0] += 900
    assert s.get(token) == USER            # exactly at the limit: still valid
    now[0] += 901
    assert s.get(token) is None
    now[0] -= 901
    assert s.get(token) is None            # and it stays gone (the entry was dropped)


def test_activity_keeps_a_session_alive_but_not_beyond_the_absolute_limit(now):
    s = SessionStore(ttl_s=3600, idle_s=900)
    token = s.create(USER)
    for _ in range(3):                     # a request every 10 minutes
        now[0] += 600
        assert s.get(token) == USER
    while now[0] < 1_000_000.0 + 3600:
        now[0] += 600
        s.get(token)
    now[0] += 1
    assert s.get(token) is None            # active for 1 h: the absolute limit still ends it


def test_ended_sessions_are_dropped_and_tokens_are_stored_hashed(now):
    s = SessionStore(ttl_s=3600, idle_s=900)
    old = s.create(USER)
    now[0] += 1000
    new = s.create(USER)                   # creating a session sweeps the idle one
    assert list(s._sessions) == [hashlib.sha256(new.encode()).hexdigest()] and old not in s._sessions
    assert all(old not in repr(v) and new not in repr(v) for v in s._sessions.values())


def test_defaults_are_the_configured_values():
    s = SessionStore()
    assert (s._ttl, s._idle) == (config.SESSION_TTL_S, config.SESSION_IDLE_TTL_S)
    assert config.SESSION_IDLE_TTL_S < config.SESSION_TTL_S


def test_idle_session_gets_401_everywhere_exactly_like_no_session(client, rt, now):
    c = login(client, "employee")
    assert c.get("/api/me").status_code == 200
    now[0] += config.SESSION_IDLE_TTL_S + 1
    for call in (lambda: c.get("/api/me"), lambda: c.post("/api/ask", json={"question": "leave days?"}),
                 lambda: c.get("/api/history")):
        r = call()
        assert r.status_code == 401 and r.json() == {"error": "authentication required"}
    assert rt.llm.calls == []


def test_requests_within_the_idle_window_keep_the_session(client, now):
    c = login(client, "employee")
    for _ in range(4):
        now[0] += config.SESSION_IDLE_TTL_S - 60
        assert c.get("/api/me").status_code == 200
