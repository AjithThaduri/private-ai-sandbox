"""Audit anchoring: the chain head, kept outside the machine, detects truncation of the log's tail."""

import re
import secrets

import pytest

from app import cli, config
from app.security.audit import AuditLog, check_anchor, format_anchor, parse_anchor, verify_chain
from helpers import login


@pytest.fixture()
def log(tmp_path):
    key = secrets.token_bytes(32)
    log = AuditLog(tmp_path / "a.jsonl", key)
    for i in range(5):
        log.record("DOCUMENT_QUERY", username="manager", latency_ms=i)
    return log, key


def _anchor(log, key):
    return verify_chain(log.path, key)["head"]


def test_head_is_the_last_record(log):
    log, key = log
    head = _anchor(log, key)
    last = log.tail(1)[0]
    assert head == {"records": 5, "event_id": "AUD-000005", "hmac": last["hmac"], "timestamp": last["timestamp"]}
    assert verify_chain(log.path, key)["last_hmac"] == head["hmac"]


def test_empty_log_has_no_head(tmp_path):
    assert verify_chain(tmp_path / "none.jsonl", secrets.token_bytes(32))["head"] is None


def test_anchor_text_round_trips_and_is_one_shell_safe_token(log):
    log, key = log
    head = _anchor(log, key)
    text = format_anchor(head)
    assert re.fullmatch(r"5/AUD-000005/[0-9a-f]{64}/[0-9T:+\-]+", text)
    assert parse_anchor(f"  {text}\n") == head


@pytest.mark.parametrize("bad", ["", "nonsense", "0/AUD-000001/" + "a" * 64 + "/t", "1/AUD-000001/zz/t",
                                 "1/AUD-000001/" + "g" * 64 + "/t", "x/AUD-000001/" + "a" * 64 + "/t",
                                 "1//" + "a" * 64 + "/t"])
def test_malformed_anchors_are_rejected(bad):
    with pytest.raises(ValueError, match="malformed anchor"):
        parse_anchor(bad)


def test_untouched_log_and_a_grown_log_match_the_anchor(log):
    log, key = log
    head = _anchor(log, key)
    assert check_anchor(log.path, key, head) == {"ok": True, "reason": None}
    log.record("LOGOUT")
    assert check_anchor(log.path, key, head)["ok"]    # appending is normal


def test_truncating_the_newest_records_is_detected_although_the_chain_still_verifies(log):
    log, key = log
    head = _anchor(log, key)
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join(lines[:3]) + "\n")  # delete the two newest records
    assert verify_chain(log.path, key)["valid"]       # the HMAC chain alone cannot see this
    res = check_anchor(log.path, key, head)
    assert not res["ok"] and "truncated" in res["reason"] and "3 records" in res["reason"]


def test_rollback_and_regrowth_is_detected(log):
    log, key = log
    head = _anchor(log, key)
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join(lines[:3]) + "\n")
    regrown = AuditLog(log.path, key)                 # the service restarts and carries on from record 3
    regrown.record("STARTUP")
    regrown.record("LOGIN")
    assert verify_chain(log.path, key)["records"] == 5
    res = check_anchor(log.path, key, head)
    assert not res["ok"] and "rolled back or rewritten" in res["reason"]


def test_a_broken_chain_fails_the_anchor_check(log):
    log, key = log
    head = _anchor(log, key)
    lines = log.path.read_text().splitlines()
    lines[1] = lines[1].replace("manager", "auditor")
    log.path.write_text("\n".join(lines) + "\n")
    res = check_anchor(log.path, key, head)
    assert not res["ok"] and "chain broken at line 2" in res["reason"]


def test_a_forged_anchor_value_does_not_match(log):
    log, key = log
    forged = {**_anchor(log, key), "hmac": "0" * 64}
    assert not check_anchor(log.path, key, forged)["ok"]


# -- command line -----------------------------------------------------------
@pytest.fixture()
def cli_log(log, monkeypatch):
    log, key = log
    monkeypatch.setattr(config, "AUDIT_FILE", log.path)
    monkeypatch.setattr(cli.keystore, "get_key", lambda name: key)
    return log


def test_cli_prints_the_anchor_and_verifies_against_it(cli_log, capsys):
    assert cli.audit_anchor() == 0
    anchor = capsys.readouterr().out.strip()
    assert anchor.startswith("5/AUD-000005/") and "\n" not in anchor
    assert cli.verify_audit(anchor) == 0
    assert "anchor: matches the log" in capsys.readouterr().out


def test_cli_reports_truncation_with_a_failing_exit_code(cli_log, capsys):
    cli.audit_anchor()
    anchor = capsys.readouterr().out.strip()
    lines = cli_log.path.read_text().splitlines()
    cli_log.path.write_text("\n".join(lines[:2]) + "\n")
    assert cli.verify_audit() == 0                    # without an anchor the truncation is invisible
    capsys.readouterr()
    assert cli.verify_audit(anchor) == 1
    assert "FAILED: log truncated" in capsys.readouterr().out


def test_cli_refuses_a_malformed_anchor_and_an_empty_log(cli_log, capsys):
    assert cli.verify_audit("garbage") == 2
    assert "malformed anchor" in capsys.readouterr().err
    cli_log.path.write_text("")
    assert cli.audit_anchor() == 1
    assert "empty" in capsys.readouterr().err


# -- web ----------------------------------------------------------------------
def test_auditor_sees_the_chain_head_and_it_matches_the_log(client, rt):
    body = login(client, "auditor").get("/api/audit").json()
    head = body["integrity"]["head"]
    assert head["records"] == body["integrity"]["records"] and body["anchor"] == format_anchor(head)
    assert check_anchor(rt.audit.path, rt.audit_key, parse_anchor(body["anchor"]))["ok"]
    assert set(head) == {"records", "event_id", "hmac", "timestamp"}   # a MAC and counts only


def test_the_chain_head_is_for_auditors_only(client):
    for user in ("employee", "manager"):
        r = login(client, user).get("/api/audit")
        assert r.status_code == 403 and "anchor" not in r.json() and "head" not in r.text
    assert client.get("/api/audit").status_code == 401
