"""Refusal branches of the question pipeline that the HTTP tests do not reach."""

import pytest

from app import pipeline
from app.documents.retrieval import AccessViolationError
from app.llm.prompting import NO_ANSWER
from app.security import privacy
from app.security.auth import User
from helpers import login

LEAVE_Q = "How many annual leave days do I get?"
ALEX = User("USR-001", "employee", "employee", "Alex Morgan", "EMP-92841")
PRIYA = User("USR-002", "manager", "manager", "Priya Raman", "EMP-93017")
NEW_MANAGER = User("USR-010", "new", "manager", "New Manager", "EMP-99999")  # no direct reports yet


def _states(out) -> dict[str, str]:
    return {s.name: s.state for s in out.trace}


def test_model_saying_the_documents_do_not_answer_is_reported_as_such(rt):
    rt.llm.reply = NO_ANSWER
    out = pipeline.answer(rt, ALEX, LEAVE_Q)
    assert out.status == "NO_ANSWER_IN_EVIDENCE" and out.answer == NO_ANSWER and out.sources == []


def test_unauthorised_passage_from_retrieval_blocks_the_request(rt, monkeypatch):
    def leak(*_args, **_kwargs):
        raise AccessViolationError("DOC-006")

    monkeypatch.setattr(rt.index, "search", leak)
    out = pipeline.answer(rt, ALEX, LEAVE_Q)
    assert (out.status, out.answer) == ("BLOCKED_ACCESS_VIOLATION", "")
    assert _states(out)["Authorised search"] == "stopped" and rt.llm.calls == []


def test_masking_failure_before_the_model_blocks_the_request(rt, monkeypatch):
    def broken(*_a, **_k):
        raise privacy.PrivacyError("simulated failure")

    monkeypatch.setattr(privacy, "sanitise", broken)
    out = pipeline.answer(rt, ALEX, LEAVE_Q)
    assert out.status == "BLOCKED_PRIVACY_FAILURE" and out.error
    assert _states(out)["Private fields hidden"] == "stopped" and rt.llm.calls == []
    assert out.doc_ids == []  # audited as: no document reached the model


def test_masking_failure_on_the_answer_blocks_it(rt, monkeypatch):
    rt.llm.reply = "MODEL-OUTPUT 22 days"
    original = privacy.sanitise

    def fails_on_answer(text, *a, **k):
        if "MODEL-OUTPUT" in text:
            raise privacy.PrivacyError("simulated failure")
        return original(text, *a, **k)

    monkeypatch.setattr(privacy, "sanitise", fails_on_answer)
    out = pipeline.answer(rt, ALEX, LEAVE_Q)
    assert (out.status, out.answer) == ("BLOCKED_PRIVACY_FAILURE", "")
    assert _states(out)["Answer checked"] == "stopped"


def test_refusals_map_to_http_status_codes(client, rt, monkeypatch):
    def leak(*_args, **_kwargs):
        raise AccessViolationError("DOC-006")

    c = login(client, "employee")
    monkeypatch.setattr(rt.index, "search", leak)
    assert c.post("/api/ask", json={"question": LEAVE_Q}).status_code == 500
    rt.llm.available = False
    monkeypatch.undo()
    assert c.post("/api/ask", json={"question": LEAVE_Q}).status_code == 503
    assert c.post("/api/ask", json={"question": "What is Priya's salary?"}).status_code == 403


def test_answered_question_records_the_documents_given_to_the_model(rt):
    out = pipeline.answer(rt, ALEX, LEAVE_Q)
    assert out.status == "SUCCESS" and out.doc_ids == ["DOC-002"]


def test_model_unavailable_has_no_fallback(client, rt):
    rt.llm.available = False
    r = login(client, "manager").post("/api/ask", json={"question": LEAVE_Q})
    assert r.status_code == 503 and "no external fallback" in r.json()["error"].lower()


@pytest.mark.parametrize("greeting", ["Hi there!", "hello", "Good morning", "what can you do?"])
def test_greeting_gets_a_fixed_reply_without_search_or_model(rt, monkeypatch, greeting):
    monkeypatch.setattr(rt.index, "search", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("searched")))
    out = pipeline.answer(rt, ALEX, greeting)
    assert out.status == "HELP" and "Employee Handbook" in out.answer and "Alex Morgan" in out.answer
    assert "Budget" not in out.answer and "Priya" not in out.answer  # only titles Alex can read
    assert rt.llm.calls == [] and out.doc_ids == [] and out.sources == []


@pytest.mark.parametrize("question, who, status", [
    ("What are my team's leave balances?", PRIYA, "SUCCESS"),            # generic: limited to her team's records
    ("What are my team's leave balances?", NEW_MANAGER, "REFUSED_OTHERS_DATA"),  # no one else's record to read
    ("What is Rohan Desai's salary?", PRIYA, "REFUSED_OTHERS_DATA"),     # named, outside her team
    ("What is Alex Morgan's salary?", NEW_MANAGER, "REFUSED_OTHERS_DATA"),   # not her report
    ("What is Jordan Blake's salary?", PRIYA, "REFUSED_OTHERS_DATA"),    # invented: same as a real outsider
    ("What is Jordan Blake's salary?", NEW_MANAGER, "REFUSED_OTHERS_DATA"),
    # no possessive: an unknown name gets the same reaction as a real person outside the user's access
    ("How much does Jordan earn?", PRIYA, "REFUSED_OTHERS_DATA"),
    ("How much does Rohan earn?", PRIYA, "REFUSED_OTHERS_DATA"),
    ("How much does Jordan earn?", ALEX, "REFUSED_OTHERS_DATA"),
    ("How much does Priya earn?", ALEX, "REFUSED_OTHERS_DATA"),
    ("How much does Daniel earn?", PRIYA, "SUCCESS"),                     # her direct report
    ("What is my salary?", ALEX, "SUCCESS"),
    ("What is my Aadhaar number?", ALEX, "SUCCESS"),                      # a capitalised field name, not a person
])
def test_personal_data_requests_are_judged_against_the_records_the_user_may_read(rt, question, who, status):
    assert pipeline.answer(rt, who, question).status == status
