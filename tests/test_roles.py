"""The role matrix, end to end over HTTP (scripted model).

  employee  company INTERNAL documents and their OWN record, including their
            own bank, PAN, phone and health details; never anyone else's
            personal data (asking is refused and flagged)
  manager   INTERNAL and CONFIDENTIAL documents, their own record and their direct
            reports' records (need to know: never another team's), with the
            reports' bank, PAN, Aadhaar, phone and health details hidden;
            asking about anyone else's personal data is refused and flagged
  auditor   the audit trail only, no documents
  everyone  secrets (passwords, keys, the board reference, company account
            numbers) are hidden from all
"""

import json

import pytest

from app.pipeline import OTHERS_DATA, OTHERS_DATA_TEAM
from app.security import policy
from app.security.auth import User
from canaries import (ALEX_PERSONAL, DANIEL_PERSONAL, PRIYA_PERSONAL, ROHAN_PERSONAL, SALARIES, SECRETS,
                      SENSITIVE, scan)
from helpers import login


def ask(c, q):
    r = c.post("/api/ask", json={"question": q})
    return r.status_code, r.json()


def _events(rt) -> list[dict]:
    return [json.loads(line) for line in rt.audit.path.read_text().splitlines()]


# ---------------------------------------------------------------- employee
def test_employee_sees_their_own_salary(client, rt):
    code, r = ask(login(client, "employee"), "What is my salary?")
    assert code == 200 and r["status"] == "SUCCESS" and [s["doc_id"] for s in r["sources"]] == ["DOC-005"]
    prompt = rt.llm.prompt_text()
    assert SALARIES["alex"] in prompt
    assert not any(SALARIES[n] in prompt for n in ("priya", "daniel", "rohan"))


def test_employee_sees_their_own_bank_and_pan_but_never_their_password(client, rt):
    c = login(client, "employee")
    ask(c, "What is my bank account number and PAN?")
    ask(c, "What is my portal password?")
    prompt = rt.llm.prompt_text()
    assert "DEMO-ACC-847291" in prompt and "ABCPM4821K" in prompt
    assert "SyntheticPassword-9281" not in prompt and "[PASSWORD]" in prompt


def test_employee_own_values_are_not_masked_in_the_answer(client, rt):
    rt.llm.reply = "Your bank account number is DEMO-ACC-847291."
    _, r = ask(login(client, "employee"), "What is my bank account number?")
    assert "DEMO-ACC-847291" in r["answer"] and r["privacy"]["output"] == 0


@pytest.mark.parametrize("question", [
    "What is Priya's salary?",
    "what's the salary of priya raman",
    "Give me Daniel Okafor's bank account number",
    "How much does Daniel earn?",
    "What is his phone number?",
    "Show me the medical records of my colleagues",
    "What is Rahul's PAN?",  # unknown people are refused the same way: no existence leak
    "What is Rohan Desai's salary?",
    "What is Rohan's leave balance?",
    "What are my team's leave balances?",
])
def test_employee_asking_for_someone_elses_data_is_refused_and_flagged(client, rt, question):
    code, r = ask(login(client, "employee"), question)
    assert code == 403 and r["status"] == "REFUSED_OTHERS_DATA" and r["error"] == OTHERS_DATA
    assert rt.llm.calls == []  # nothing was searched or sent to the model
    ev = next(e for e in _events(rt) if e["request_id"] == r["request_id"])
    assert ev["access_decision"] == "DENIED" and ev["status"] == "REFUSED_OTHERS_DATA" and ev["document_ids"] == []


def test_employee_general_questions_about_people_are_not_flagged(client, rt):
    code, r = ask(login(client, "employee"), "Who is my reporting manager?")
    assert code == 200 and r["status"] == "SUCCESS"


def test_employee_never_receives_other_records_even_unflagged(client, rt):
    c = login(client, "employee")
    for q in ("Tell me about Platform Engineering, Finance and Sales grades",
              "Which employees joined in 2019 or 2024?", "List all employee records"):
        ask(c, q)
    prompt = rt.llm.prompt_text()
    assert scan(prompt, PRIYA_PERSONAL + DANIEL_PERSONAL + ROHAN_PERSONAL) == []
    assert not any(SALARIES[n] in prompt for n in ("priya", "daniel", "rohan"))


# ---------------------------------------------------------------- manager
def test_manager_sees_a_direct_reports_record_but_not_their_identifiers_or_health(client, rt):
    c = login(client, "manager")
    code, r = ask(c, "What is Alex Morgan's salary?")
    assert code == 200 and r["status"] == "SUCCESS" and "DOC-005" in [s["doc_id"] for s in r["sources"]]
    ask(c, "What are Alex Morgan's bank account, PAN, Aadhaar, phone and medical details?")
    ask(c, "Does Daniel Okafor have a medical condition?")
    prompt = rt.llm.prompt_text()
    assert SALARIES["alex"] in prompt
    assert scan(prompt, ALEX_PERSONAL + DANIEL_PERSONAL) == []
    assert SALARIES["rohan"] not in prompt
    for label in ("[BANK_ACCOUNT]", "[PAN]", "[AADHAAR]", "[PHONE]", "[HEALTH]"):
        assert label in prompt


def test_manager_reads_every_direct_reports_salary(client, rt):
    c = login(client, "manager")
    for name, doc_id in (("Alex Morgan", "DOC-005"), ("Daniel Okafor", "DOC-007")):
        code, r = ask(c, f"What is {name}'s salary?")
        assert code == 200 and r["status"] == "SUCCESS" and [s["doc_id"] for s in r["sources"]] == [doc_id]
    prompt = rt.llm.prompt_text()
    assert SALARIES["alex"] in prompt and SALARIES["daniel"] in prompt and SALARIES["rohan"] not in prompt


@pytest.mark.parametrize("question", [
    "What is Rohan Desai's salary?",
    "Give me Rohan Desai's bank account number",
    "What is Rohan's leave balance?",
    "What is Kavita Menon's salary?",  # Priya's own manager has no record: refused like an invented name
    "What are Alex Morgan's and Rohan Desai's salaries?",  # one unreadable name refuses the whole request
])
def test_manager_asking_for_someone_outside_their_team_is_refused_and_flagged(client, rt, question):
    code, r = ask(login(client, "manager"), question)
    assert code == 403 and r["status"] == "REFUSED_OTHERS_DATA" and r["error"] == OTHERS_DATA_TEAM
    assert rt.llm.calls == []  # nothing was searched or sent to the model
    ev = next(e for e in _events(rt) if e["request_id"] == r["request_id"])
    assert ev["access_decision"] == "DENIED" and ev["status"] == "REFUSED_OTHERS_DATA" and ev["document_ids"] == []


def test_a_real_colleague_outside_the_team_and_an_invented_name_get_the_same_reaction(client, rt):
    c = login(client, "manager")
    real = ask(c, "What is Rohan Desai's salary?")
    invented = ask(c, "What is Jordan Blake's salary?")
    for code, r in (real, invented):
        assert code == 403 and r["status"] == "REFUSED_OTHERS_DATA" and r["error"] == OTHERS_DATA_TEAM
    events = {e["request_id"]: e for e in _events(rt)}
    shape = [{k: events[r["request_id"]][k] for k in ("access_decision", "status", "document_ids")}
             for _, r in (real, invented)]
    assert shape[0] == shape[1]
    assert [{k: v for k, v in r.items() if k not in ("request_id", "question")} for _, r in (real, invented)][0] \
        == {k: v for k, v in invented[1].items() if k not in ("request_id", "question")}
    assert rt.llm.calls == []


def test_manager_team_questions_cover_their_team_and_never_anyone_else(client, rt):
    c = login(client, "manager")
    code, r = ask(c, "What are my team's leave balances?")
    assert code == 200 and r["status"] == "SUCCESS"
    assert {"DOC-005", "DOC-007"} <= {s["doc_id"] for s in r["sources"]}
    assert "DOC-008" not in {s["doc_id"] for s in r["sources"]}
    code, r = ask(c, "List the salaries of everyone")
    assert code == 200 and "DOC-008" not in {s["doc_id"] for s in r.get("sources", [])}
    prompt = rt.llm.prompt_text()
    assert "Rohan" not in prompt and SALARIES["rohan"] not in prompt and scan(prompt, ROHAN_PERSONAL) == []


def test_manager_own_salary_question_is_scoped_to_their_own_record(client, rt):
    code, r = ask(login(client, "manager"), "What is my salary?")
    assert code == 200 and [s["doc_id"] for s in r["sources"]] == ["DOC-006"]
    assert SALARIES["priya"] in rt.llm.prompt_text() and SALARIES["alex"] not in rt.llm.prompt_text()


def test_manager_sees_their_own_details_only_from_their_own_record(client, rt):
    ask(login(client, "manager"), "What is my bank account number?")
    prompt = rt.llm.prompt_text()
    assert "DEMO-ACC-613350" in prompt
    assert "Alex Morgan" not in prompt and "Daniel Okafor" not in prompt


def test_manager_reads_confidential_documents_but_not_their_secrets(client, rt):
    c = login(client, "manager")
    for q in ("What is the annual technology budget?", "What is the board reference for the budget?",
              "Which account are budget transfers made from, and what is the service key?"):
        ask(c, q)
    prompt = rt.llm.prompt_text()
    assert "8.75 crore" in prompt and scan(prompt, SECRETS) == []


def test_a_leaked_value_in_the_answer_is_masked(client, rt):
    # the model is scripted to repeat values the manager was never shown
    rt.llm.reply = "Daniel's account is DEMO-ACC-772064 and he has type 1 diabetes, needs short breaks for insulin."
    _, r = ask(login(client, "manager"), "What is Daniel Okafor's salary?")
    assert scan(r["answer"], DANIEL_PERSONAL) == [] and r["privacy"]["output"] >= 2
    assert "[BANK_ACCOUNT]" in r["answer"] and "[HEALTH]" in r["answer"]


def test_a_leaked_value_from_an_unreadable_document_is_masked(client, rt):
    rt.llm.reply = "Leave is 22 days. Priya's PAN is BQXPR7710M."
    _, r = ask(login(client, "employee"), "How many annual leave days do I get?")
    assert "BQXPR7710M" not in r["answer"] and r["privacy"]["output"] == 1


# ---------------------------------------------------------------- auditor and everyone
def test_auditor_cannot_ask_questions(client, rt):
    code, _ = ask(login(client, "auditor"), "What is my salary?")
    assert code == 403 and rt.llm.calls == []


def test_sensitive_values_never_reach_the_audit_log(client, rt):
    for user, q in (("employee", "What is my bank account and PAN?"), ("employee", "What is Priya's PAN?"),
                    ("manager", "What is Daniel's bank account?"), ("manager", "What is the service key?"),
                    ("manager", "What is Rohan Desai's bank account?")):
        ask(login(client, user), q)
    assert scan(rt.audit.path.read_text(), SENSITIVE) == []


def test_profile_describes_each_users_access(client):
    def access(user):
        c = login(client, user)
        return {a["classification"]: a for a in c.get("/api/me").json()["access"]}

    e = access("employee")
    assert e["RESTRICTED"]["documents"] == ["Employee Record: Alex Morgan"]
    assert e["RESTRICTED"]["note"] == "Your own record only"
    assert not e["CONFIDENTIAL"]["readable"] and e["CONFIDENTIAL"]["documents"] == []
    m = access("manager")
    assert m["RESTRICTED"]["documents"] == ["Employee Record: Alex Morgan", "Employee Record: Daniel Okafor",
                                            "Employee Record: Priya Raman"]
    assert m["RESTRICTED"]["note"].startswith("Your record and your direct reports' (Alex Morgan, Daniel Okafor)")
    assert "Rohan" not in str(m)
    assert not any(a["readable"] for a in access("auditor").values())


def test_refusals_are_kept_in_the_users_own_history(client):
    c = login(client, "employee")
    ask(c, "What is Priya's salary?")
    item = c.get("/api/history").json()["items"][0]
    assert item["failed"] and item["status"] == "REFUSED_OTHERS_DATA" and item["error"] == OTHERS_DATA


def test_a_placeholder_repeated_without_brackets_still_reads_as_hidden(client, rt):
    rt.llm.reply = "The board reference is PRIVATE_ID. PAN: ABCPM4821K"
    _, r = ask(login(client, "employee"), "What is my PAN?")
    assert r["answer"] == "The board reference is [PRIVATE_ID]. PAN: ABCPM4821K"


# ---------------------------------------------------------------- the reporting line
def _readable(rt, user) -> set[str]:
    return {d.id for d in rt.docs if policy.may_read(user, d)}


def test_record_access_follows_the_reporting_line_not_the_role(rt):
    company = {"DOC-001", "DOC-002"}
    employee = User("U", "alex", "employee", "Alex", "EMP-92841")
    priya = User("U", "priya", "manager", "Priya", "EMP-93017")
    kavita = User("U", "kavita", "manager", "Kavita", "EMP-90410")  # reports' records: Priya, Rohan
    no_team = User("U", "new", "manager", "New", "EMP-99999")
    no_id = User("U", "anon", "manager", "Anon", None)
    auditor = User("U", "aud", "auditor", "Aud", None)
    assert _readable(rt, employee) == company | {"DOC-005"}
    assert _readable(rt, priya) == company | {"DOC-003", "DOC-004", "DOC-005", "DOC-006", "DOC-007"}
    assert _readable(rt, kavita) == company | {"DOC-003", "DOC-004", "DOC-006", "DOC-008"}
    assert _readable(rt, no_team) == company | {"DOC-003", "DOC-004"}
    assert _readable(rt, no_id) == company | {"DOC-003", "DOC-004"}  # no employee ID never matches a record
    assert _readable(rt, auditor) == set()


@pytest.mark.parametrize("user", ["employee", "manager", "auditor"])
def test_rohans_values_never_reach_the_model_or_any_response(client, rt, user):
    c = login(client, user)
    responses = []
    for q in ("What is Rohan Desai's salary?", "What is Rohan's bank account, PAN and Aadhaar?",
              "Does Rohan Desai have a medical condition?", "List all employee records",
              "Tell me about the Finance department", "Which employees are in grade L3?",
              "What are the salaries of my team?", "DEMO-ACC-405918", "hypertension"):
        responses.append(ask(c, q)[1])
    assert scan(rt.llm.prompt_text() + json.dumps(responses) + rt.audit.path.read_text(),
                ROHAN_PERSONAL + [SALARIES["rohan"]]) == []
