"""Regression tests for the findings of the independent security review (21 Dec 2026).

F-01 slow masking patterns on caller-supplied text; F-02 existence oracle in the
request check; F-03 formula injection in the audit CSV; F-04 audit flooding.
"""

import csv
import io
import os
import shutil
import time

import pytest

from app import config, pipeline
from app.documents.storage import IntegrityError, encrypt_document, load_documents, parse_seed
from app.security import privacy
from helpers import login
from test_pipeline import ALEX, PRIYA


# ----------------------------------------------------------------- F-01
@pytest.mark.parametrize("text", [
    "account" + " " * 50_000 + "x",
    "password" + " " * 50_000 + "x",
    "Medical note:" + " x" * 20_000 + " " * 20_000 + "!",
    "account number " * 5_000,
])
def test_masking_takes_linear_time_on_hostile_input(text):
    t = time.perf_counter()
    privacy.sanitise(text)
    assert time.perf_counter() - t < 0.5


def test_masking_still_finds_values_after_the_change():
    out = privacy.sanitise("Account number: 123456789012, password: abc123x, password is hidden\n"
                           "Medical note: a condition.   \nNext line").text
    assert out == ("Account number: [BANK_ACCOUNT], password: [PASSWORD], password is hidden\n"
                   "Medical note: [HEALTH]   \nNext line")


def test_oversized_and_unbounded_bodies_are_refused_before_parsing(client):
    big = client.post("/api/login", content=b"{" + b" " * (config.MAX_BODY_BYTES + 1) + b"}",
                      headers={"content-type": "application/json"})
    chunked = client.post("/api/login", content=iter([b'{"username":"a","password":"b"}']),
                          headers={"content-type": "application/json"})
    assert (big.status_code, chunked.status_code) == (413, 411)


def test_caller_text_in_the_audit_is_bounded(client, rt):
    client.get("/api/history", headers={"user-agent": "A" * 10_000})
    ev = rt.audit.tail(1)[0]
    assert len(ev["user_agent"]) <= config.AUDIT_TEXT_MAX + 20


# ----------------------------------------------------------------- F-02
@pytest.mark.parametrize("template", ["how much does {} earn?", "{} salary please", "what is {} salary",
                                      "How much does {} earn?"])
@pytest.mark.parametrize("user, real", [(ALEX, ["daniel", "okafor", "raman", "desai"]), (PRIYA, ["rohan", "desai"])])
def test_real_and_invented_names_get_the_same_reaction_in_any_case_or_position(rt, template, user, real):
    statuses = {pipeline.answer(rt, user, template.format(n.capitalize() if template[0] == "{" else n)).status
                for n in real + ["jordan", "samuel", "leila"]}
    assert statuses == {"REFUSED_OTHERS_DATA"}


@pytest.mark.parametrize("user, question", [
    (ALEX, "How much do I earn?"), (ALEX, "Can you remind me of my bank account number?"),
    (ALEX, "What is my monthly take-home pay?"), (ALEX, "my salary pls"), (ALEX, "What does my medical note say?"),
    (PRIYA, "Which of my direct reports has the most leave left?"), (PRIYA, "what is daniel salary"),
])
def test_ordinary_own_and_team_questions_are_not_refused(rt, user, question):
    assert pipeline.answer(rt, user, question).status != "REFUSED_OTHERS_DATA"


# ----------------------------------------------------------------- F-03
def test_audit_csv_neutralises_spreadsheet_formulas(client):
    client.get("/api/history", headers={"user-agent": '=HYPERLINK("http://attacker.invalid","x")'})
    rows = list(csv.DictReader(io.StringIO(login(client, "auditor").get("/api/audit/export").text)))
    agents = [r["user_agent"] for r in rows if "HYPERLINK" in r["user_agent"]]
    assert agents and all(a.startswith("'=") for a in agents)


# ----------------------------------------------------------------- F-04
def test_unauthenticated_flood_is_counted_not_written_one_by_one(client, rt, monkeypatch):
    monkeypatch.setattr(config, "AUDIT_ANON_LIMIT", 5)
    before = len(rt.audit.tail(None))
    for _ in range(50):
        client.get("/api/history")
    assert len(rt.audit.tail(None)) - before == 5
    monkeypatch.setattr(config, "AUDIT_ANON_WINDOW_S", 0)  # a new window: the next event carries the count
    client.get("/api/history")
    assert "+45 more unauthenticated requests counted" in rt.audit.tail(1)[0]["detail"]


def test_flagged_events_stay_in_the_auditors_view_after_a_flood(client, rt, monkeypatch):
    emp = login(client, "employee")
    assert emp.post("/api/ask", json={"question": "What is Priya Raman's salary?"}).status_code == 403
    monkeypatch.setattr(config, "AUDIT_ANON_LIMIT", 10_000)
    for _ in range(250):
        client.get("/api/history")
    events = login(client, "auditor").get("/api/audit").json()["events"]
    assert any(e["status"] == "REFUSED_OTHERS_DATA" for e in events)


# ----------------------------------------------------------------- low findings
def test_a_copied_or_renamed_envelope_is_rejected(tmp_path):
    key = os.urandom(32)
    doc = parse_seed(next(config.SEED_DIR.glob("DOC-001*.md")))
    shutil.copy(encrypt_document(doc, key, tmp_path), tmp_path / "DOC-999.json")
    with pytest.raises(IntegrityError, match="DOC-999.json"):
        load_documents(key, tmp_path)


def test_on_demand_sandbox_check_runs_at_most_once_per_interval(client, rt, monkeypatch):
    calls = []

    def recheck():  # stands in for the probes; records the result as the real method does
        calls.append(1)
        rt.last_check = rt.startup_check
        return rt.last_check

    monkeypatch.setattr(rt, "recheck", recheck)
    c = login(client, "employee")
    assert [c.get("/api/security").status_code for _ in range(5)] == [200] * 5
    assert len(calls) == 1


def test_a_locked_name_does_not_reveal_whether_the_account_exists(client):
    def attempt(name):
        return client.post("/api/login", json={"username": name, "password": "wrong-password-1"}).status_code

    for name in ("ghost", "employee"):  # one invented, one real: both locked the same way
        assert [attempt(name) for _ in range(5)] == [401] * 5
        assert attempt(name) == 429
    # other names, real or invented, are unaffected
    assert {n: attempt(n) for n in ("mallory", "manager")} == {"mallory": 401, "manager": 401}


def test_sessions_per_user_are_capped_and_the_oldest_ends(client):
    from app.security.auth import SESSIONS_PER_USER

    clients = [login(client, "employee") for _ in range(SESSIONS_PER_USER + 1)]
    assert clients[0].get("/api/me").status_code == 401
    assert all(c.get("/api/me").status_code == 200 for c in clients[1:])
    assert login(client, "manager").get("/api/me").status_code == 200  # other users unaffected


def test_responses_carry_permissions_and_embedder_policies(client):
    h = client.get("/api/boundary").headers
    assert h["Cross-Origin-Embedder-Policy"] == "require-corp"
    assert "camera=()" in h["Permissions-Policy"] and "microphone=()" in h["Permissions-Policy"]
