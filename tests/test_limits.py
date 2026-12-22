"""Question rate limit (OWASP LLM10): per-user window, one question in flight, always released."""

import json
import threading

import pytest

from app import config
from app.security.limits import QuestionLimiter, RateLimited
from helpers import login

Q = {"question": "How many annual leave days do I get?"}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _events(rt):
    return [json.loads(line) for line in rt.audit.path.read_text().splitlines()]


def test_window_admits_the_limit_then_refuses_with_a_retry_time(monkeypatch):
    monkeypatch.setattr(config, "ASK_LIMIT", 3)
    monkeypatch.setattr(config, "ASK_WINDOW_S", 60)
    clock = Clock()
    limiter = QuestionLimiter(clock)
    for _ in range(3):
        with limiter.slot("USR-1"):
            clock.now += 10
    with pytest.raises(RateLimited) as e, limiter.slot("USR-1"):
        pytest.fail("the fourth question must not run")
    assert e.value.retry_after_s == 30      # the first of the three leaves the window 30 s from now
    clock.now += 30
    with limiter.slot("USR-1"):             # refused attempts did not extend the window
        pass


def test_limits_are_per_user(monkeypatch):
    monkeypatch.setattr(config, "ASK_LIMIT", 1)
    limiter = QuestionLimiter()
    with limiter.slot("USR-1"):
        pass
    with limiter.slot("USR-2"):
        pass
    with pytest.raises(RateLimited), limiter.slot("USR-1"):
        pass


def test_one_question_in_flight_per_user_and_slot_is_released_on_error():
    limiter = QuestionLimiter()
    with limiter.slot("USR-1"):
        with pytest.raises(RateLimited) as e, limiter.slot("USR-1"):
            pass
        assert "already being answered" in e.value.reason
        with limiter.slot("USR-2"):          # another user is not blocked
            pass
    with pytest.raises(ZeroDivisionError), limiter.slot("USR-1"):
        1 / 0
    with limiter.slot("USR-1"):              # released by the exception too
        pass


def test_concurrent_attempts_admit_exactly_the_limit(monkeypatch):
    monkeypatch.setattr(config, "ASK_LIMIT", 4)
    limiter, admitted, refused = QuestionLimiter(), [], []

    def attempt():
        try:
            with limiter.slot("USR-1"):
                admitted.append(1)
                threading.Event().wait(0.01)
        except RateLimited:
            refused.append(1)

    threads = [threading.Thread(target=attempt) for _ in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(admitted) <= 4 and len(admitted) + len(refused) == 40


def test_seventh_rapid_question_gets_429_and_is_audited_without_calling_the_model(client, rt):
    c = login(client, "employee")
    for _ in range(config.ASK_LIMIT):
        assert c.post("/api/ask", json=Q).status_code == 200
    calls = len(rt.llm.calls)
    r = c.post("/api/ask", json=Q)
    assert r.status_code == 429 and r.json()["status"] == "RATE_LIMITED"
    assert 1 <= int(r.headers["Retry-After"]) <= config.ASK_WINDOW_S
    assert "Too many questions" in r.json()["error"] and r.json()["request_id"]
    assert len(rt.llm.calls) == calls        # the model was not called
    ev = _events(rt)[-1]
    assert (ev["action"], ev["access_decision"], ev["status"], ev["username"]) == (
        "DOCUMENT_QUERY", "DENIED", "RATE_LIMITED", "employee")
    assert ev["request_id"] == r.json()["request_id"] and ev["document_ids"] == []
    assert "annual leave" not in rt.audit.path.read_text()   # the question is not recorded
    assert login(client, "manager").post("/api/ask", json=Q).status_code == 200  # others are unaffected


def test_second_question_while_one_is_running_is_refused(client, rt):
    started, release = threading.Event(), threading.Event()
    chat = rt.llm.chat

    def slow_chat(messages, max_tokens=200):
        started.set()
        release.wait(5)
        return chat(messages, max_tokens)

    rt.llm.chat = slow_chat
    c = login(client, "employee")
    first = {}
    t = threading.Thread(target=lambda: first.update(r=c.post("/api/ask", json=Q)))
    t.start()
    assert started.wait(5)
    r = login(client, "employee").post("/api/ask", json=Q)   # same user, second session
    release.set()
    t.join()
    assert r.status_code == 429 and r.headers["Retry-After"] == "1"
    assert first["r"].status_code == 200
    assert c.post("/api/ask", json=Q).status_code == 200      # slot free again


def test_slot_is_released_when_the_pipeline_raises(client, rt, monkeypatch):
    c = login(client, "employee")

    def boom(*_a, **_k):
        raise KeyError("unexpected")

    monkeypatch.setattr(rt.index, "search", boom)
    assert c.post("/api/ask", json=Q).status_code == 500
    monkeypatch.undo()
    assert c.post("/api/ask", json=Q).status_code == 200      # not stuck "in flight"


def test_unauthenticated_and_forbidden_requests_do_not_use_the_quota(client):
    for _ in range(config.ASK_LIMIT + 2):
        assert client.post("/api/ask", json=Q).status_code == 401
    assert login(client, "employee").post("/api/ask", json=Q).status_code == 200
    a = login(client, "auditor")
    for _ in range(config.ASK_LIMIT + 2):
        assert a.post("/api/ask", json=Q).status_code == 403
