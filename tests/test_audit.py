"""Audit trail: what is recorded, what is not, and tamper evidence."""

import json
import secrets

import pytest

from app.security import privacy
from app.security.audit import EVENT_FIELDS, UNRECORDED, AuditLog, verify_chain
from canaries import scan
from helpers import login


def _events(rt) -> list[dict]:
    return [json.loads(line) for line in rt.audit.path.read_text().splitlines()]


def test_every_query_is_audited_with_documents_and_no_raw_text(client, rt):
    c = login(client, "manager")
    r = c.post("/api/ask", json={"question": "What is the annual technology budget? my PAN is ABCPM4821K"}).json()
    ev = next(e for e in _events(rt) if e["request_id"] == r["request_id"])
    assert ev["action"] == "DOCUMENT_QUERY" and ev["username"] == "manager" and ev["role"] == "manager"
    assert ev["document_ids"] == ["DOC-003"] and ev["access_decision"] == "ALLOWED"
    assert ev["sensitive_values_masked"] == r["privacy"]
    assert ev["client_ip"] == "testclient" and ev["user_agent"]
    raw = rt.audit.path.read_text()
    assert "technology budget" not in raw  # the question itself is not stored
    assert "8.75" not in raw               # nor the answer
    assert scan(raw) == []


def test_every_event_has_the_same_fields(client, rt):
    login(client, "manager").post("/api/ask", json={"question": "leave days?"})
    client.post("/api/login", json={"username": "nobody", "password": "x" * 12})
    keys = {"event_id", "timestamp", "action", "prev_hmac", "hmac", *EVENT_FIELDS}
    assert all(set(ev) == keys for ev in _events(rt))


def test_denials_and_failed_logins_are_audited(client, rt):
    client.post("/api/login", json={"username": "ABCPM4821K", "password": "SyntheticPassword-9281"})
    login(client, "auditor").post("/api/ask", json={"question": "leave days?"})
    raw = rt.audit.path.read_text()
    assert '"status": "INVALID_CREDENTIALS"' in raw and '"username": "unknown-username"' in raw
    assert '"status": "FORBIDDEN_FOR_ROLE"' in raw
    assert scan(raw) == []


def test_rejected_requests_are_audited_without_values(client, rt):
    c = login(client, "employee")
    r = c.post("/api/ask", json={"question": "leave?", "role": "manager", "secret": "SyntheticPassword-9281"})
    assert r.status_code == 422
    ev = [e for e in _events(rt) if e["action"] == "REQUEST_REJECTED"][-1]
    assert ev["username"] == "employee" and "role" in ev["detail"] and "secret" in ev["detail"]
    assert "SyntheticPassword" not in rt.audit.path.read_text() and "manager" not in ev["detail"]


def test_unexpected_error_is_audited_and_fails_closed(client, rt, monkeypatch):
    c = login(client, "manager")

    def boom(*_args, **_kwargs):
        raise KeyError("unexpected")

    monkeypatch.setattr(rt.index, "search", boom)
    r = c.post("/api/ask", json={"question": "How many annual leave days do I get?"})
    assert r.status_code == 500 and "Traceback" not in r.text and rt.llm.calls == []
    ev = _events(rt)[-1]
    assert ev["action"] == "DOCUMENT_QUERY" and ev["status"] == "ERROR" and ev["request_id"] == r.json()["request_id"]


def test_audit_rejects_unexpected_fields(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", secrets.token_bytes(32))
    with pytest.raises(ValueError, match="unexpected fields"):
        log.record("DOCUMENT_QUERY", prompt="raw prompt text")


def test_free_text_is_masked_or_dropped(tmp_path, monkeypatch):
    log = AuditLog(tmp_path / "a.jsonl", secrets.token_bytes(32))
    assert "DEMO-ACC-847291" not in log.record("X", detail="acct DEMO-ACC-847291")["detail"]

    def broken(_text):
        raise privacy.PrivacyError("masking down")

    monkeypatch.setattr(privacy, "sanitise", broken)
    assert log.record("X", detail="anything")["detail"] == UNRECORDED


def test_chain_detects_edited_record(tmp_path):
    key = secrets.token_bytes(32)
    log = AuditLog(tmp_path / "a.jsonl", key)
    for i in range(5):
        log.record("DOCUMENT_QUERY", username="manager", document_ids=["DOC-003"], latency_ms=i)
    assert verify_chain(log.path, key)["valid"]
    lines = log.path.read_text().splitlines()
    lines[2] = lines[2].replace('"DOC-003"', '"DOC-001"')
    log.path.write_text("\n".join(lines) + "\n")
    res = verify_chain(log.path, key)
    assert not res["valid"] and res["broken_at_line"] == 3


def test_chain_detects_deleted_record(tmp_path):
    key = secrets.token_bytes(32)
    log = AuditLog(tmp_path / "a.jsonl", key)
    for _ in range(3):
        log.record("X")
    lines = log.path.read_text().splitlines()
    del lines[1]
    log.path.write_text("\n".join(lines) + "\n")
    assert not verify_chain(log.path, key)["valid"]


def test_chain_reports_unreadable_line_without_crashing(tmp_path):
    key = secrets.token_bytes(32)
    log = AuditLog(tmp_path / "a.jsonl", key)
    log.record("X")
    with log.path.open("a") as f:
        f.write("{not json\n")
    res = verify_chain(log.path, key)
    assert not res["valid"] and res["broken_at_line"] == 2
    assert len(log.tail()) == 1  # readable records are still listed


def test_reopened_log_continues_the_chain(tmp_path):
    key = secrets.token_bytes(32)
    AuditLog(tmp_path / "a.jsonl", key).record("STARTUP")
    second = AuditLog(tmp_path / "a.jsonl", key).record("SHUTDOWN")
    assert second["event_id"] == "AUD-000002"
    res = verify_chain(tmp_path / "a.jsonl", key)
    assert res["valid"] and res["records"] == 2 and res["last_hmac"] == second["hmac"]


def test_chain_reports_non_utf8_bytes_without_crashing(tmp_path):
    key = secrets.token_bytes(32)
    log = AuditLog(tmp_path / "a.jsonl", key)
    log.record("X")
    with log.path.open("ab") as f:
        f.write(b"\xff\xfe garbage\n")
    res = verify_chain(log.path, key)
    assert not res["valid"] and res["broken_at_line"] == 2 and res["reason"] == "unreadable record"


def test_every_event_records_the_client_address(client, rt):
    client.post("/api/login", json={"username": "nobody", "password": "x" * 12})
    login(client, "employee").get("/api/history")
    request_events = [e for e in _events(rt) if e["action"] in ("LOGIN", "HISTORY_VIEW")]
    assert request_events and all(e["client_ip"] == "testclient" for e in request_events)


def test_auditor_exports_the_trail_as_csv_and_the_export_is_audited(client, rt):
    login(client, "employee").post("/api/ask", json={"question": "What is Priya's salary?"})
    a = login(client, "auditor")
    r = a.get("/api/audit/export")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    rows = r.text.splitlines()
    assert rows[0].startswith("event_id,timestamp,action,user_id,username,role,client_ip")
    assert any("REFUSED_OTHERS_DATA" in row for row in rows)
    assert _events(rt)[-1]["action"] == "AUDIT_EXPORT"
    assert login(client, "employee").get("/api/audit/export").status_code == 403
    assert scan(r.text) == []
