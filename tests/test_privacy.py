"""The masking engine and log protection (unit level)."""

import logging
import sys

import pytest

from app import config
from app.documents.storage import parse_seed
from app.logging_setup import MaskingFilter
from app.security import privacy
from canaries import SENSITIVE, scan


@pytest.mark.parametrize("text,label", [
    ("call +1-202-555-0147", "PHONE"),
    ("call +91 98480 22314", "PHONE"),
    ("acct DEMO-ACC-847291", "BANK_ACCOUNT"),
    ("account number: 123456789012", "BANK_ACCOUNT"),
    ("key DEMO-KEY-ABC123XYZ", "API_KEY"),
    ("SyntheticPassword-9281", "PASSWORD"),
    ("my password is hunter2-xyz", "PASSWORD"),
    ("ref PRIVATE-CANARY-47291", "PRIVATE_ID"),
    ("PAN ABCPM4821K", "PAN"),
    ("aadhaar 1234 5678 9012", "AADHAAR"),
    ("Medical note: Seasonal asthma, carries an inhaler.", "HEALTH"),
])
def test_each_kind_of_sensitive_value_is_masked(text, label):
    r = privacy.sanitise(text)
    assert r.counts[label] == 1 and f"[{label}]" in r.text


def test_names_emails_ids_and_business_facts_are_not_masked():
    t = ("Alex Morgan (EMP-92841, alex.morgan@ardent.example.test) reports to Priya Raman. "
         "The budget is ₹8.75 crore, target 37%, 22 days leave, extension 4417, approved 14 November 2026. "
         "The portal password is hidden by policy.")
    assert privacy.sanitise(t).text == t


def test_every_planted_value_is_detected():
    found = {v.lower() for p in config.SEED_DIR.glob("DOC-*.md") for _, v in privacy.find(parse_seed(p).body)}
    assert {v.lower() for v in SENSITIVE} <= found


def test_only_the_requested_labels_are_hidden_and_kept_values_stay():
    t = "PAN ABCPM4821K, key DEMO-KEY-ABC123XYZ, PAN BQXPR7710M"
    assert privacy.sanitise(t, hide=frozenset({"API_KEY"})).text == "PAN ABCPM4821K, key [API_KEY], PAN BQXPR7710M"
    assert privacy.sanitise(t, keep=frozenset({"ABCPM4821K"})).text == "PAN ABCPM4821K, key [API_KEY], PAN [PAN]"


def test_lower_case_identifiers_are_masked():
    r = privacy.sanitise("pan abcpm4821k, demo-acc-847291, demo-key-abc123xyz, private-canary-47291")
    assert r.counts == {"PAN": 1, "BANK_ACCOUNT": 1, "API_KEY": 1, "PRIVATE_ID": 1}


def test_log_records_are_masked():
    rec = logging.LogRecord("t", logging.ERROR, __file__, 1, "pan %s acct %s", ("ABCPM4821K", "DEMO-ACC-847291"), None)
    MaskingFilter().filter(rec)
    assert scan(rec.getMessage()) == []


def test_exception_text_is_masked():
    try:
        raise ValueError("bad value SyntheticPassword-9281")
    except ValueError:
        rec = logging.LogRecord("t", logging.ERROR, __file__, 1, "failed", (), sys.exc_info())
    MaskingFilter().filter(rec)
    assert scan(rec.getMessage()) == [] and rec.exc_info is None


def test_non_text_input_fails_closed():
    with pytest.raises(privacy.PrivacyError):
        privacy.sanitise(None)  # type: ignore[arg-type]
