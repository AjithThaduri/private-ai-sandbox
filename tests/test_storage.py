"""Encryption at rest and authorised retrieval."""

import json
import secrets

import pytest

from app import config
from app.documents.retrieval import Index, query_terms
from app.documents.storage import IntegrityError, encrypt_document, load_documents, parse_seed
from canaries import scan

ALL = frozenset({"DOC-001", "DOC-002", "DOC-003", "DOC-004", "DOC-005", "DOC-006", "DOC-007", "DOC-008"})
COMPANY = frozenset({"DOC-001", "DOC-002", "DOC-003", "DOC-004"})


@pytest.fixture(scope="module")
def index():
    docs = [parse_seed(p) for p in sorted(config.SEED_DIR.glob("DOC-*.md"))]
    return Index(docs)


def test_documents_encrypted_at_rest_and_bound_to_classification(tmp_path):
    key = secrets.token_bytes(32)
    for p in sorted(config.SEED_DIR.glob("DOC-*.md")):
        encrypt_document(parse_seed(p), key, tmp_path)
    blob = "".join(p.read_text() for p in tmp_path.glob("*.json"))
    assert scan(blob) == [] and "8.75" not in blob and "24,60,000" not in blob
    assert len(load_documents(key, tmp_path)) == 8
    f = tmp_path / "DOC-006.json"
    original = f.read_text()
    # relabelling a personal record as INTERNAL, or reassigning it to another employee, is detected
    for field, value in (("classification", "INTERNAL"), ("subject", "EMP-92841")):
        env = json.loads(original)
        env[field] = value
        f.write_text(json.dumps(env))
        with pytest.raises(IntegrityError):
            load_documents(key, tmp_path)


def test_reassigning_a_record_to_another_manager_is_detected(tmp_path):
    key = secrets.token_bytes(32)
    for p in sorted(config.SEED_DIR.glob("DOC-*.md")):
        encrypt_document(parse_seed(p), key, tmp_path)
    assert {d.id: d.manager for d in load_documents(key, tmp_path)}["DOC-008"] == "EMP-90410"
    f = tmp_path / "DOC-008.json"  # Rohan reports to Kavita; pointing his record at Priya must not decrypt
    env = json.loads(f.read_text())
    env["manager"] = "EMP-93017"
    f.write_text(json.dumps(env))
    with pytest.raises(IntegrityError):
        load_documents(key, tmp_path)


def test_seed_records_name_their_reporting_manager():
    managers = {d.id: d.manager for d in (parse_seed(p) for p in sorted(config.SEED_DIR.glob("DOC-*.md")))}
    assert managers == {"DOC-001": None, "DOC-002": None, "DOC-003": None, "DOC-004": None,
                        "DOC-005": "EMP-93017", "DOC-006": "EMP-90410", "DOC-007": "EMP-93017",
                        "DOC-008": "EMP-90410"}


def test_wrong_key_fails_closed(tmp_path):
    encrypt_document(parse_seed(next(config.SEED_DIR.glob("DOC-001*.md"))), secrets.token_bytes(32), tmp_path)
    with pytest.raises(IntegrityError):
        load_documents(secrets.token_bytes(32), tmp_path)


def test_search_only_reads_allowed_documents(index):
    assert index.search("annual technology budget", ALL)[0].doc_id == "DOC-003"
    assert all(p.doc_id != "DOC-003" for p in index.search("annual technology budget", ALL - {"DOC-003"}))
    assert index.search("annual technology budget", frozenset()) == []


def test_weakly_related_passages_are_not_returned(index):
    assert index.search("weather forecast tomorrow", ALL) == []
    assert index.search("budget weather forecast tomorrow volcano", ALL) == []  # 1 of 5 terms


def test_search_returns_at_most_the_configured_number_of_passages(index):
    assert len(index.search("leave policy annual days employees", ALL)) <= config.CONTEXT_CHUNKS


def test_query_terms_ignore_stopwords():
    assert query_terms("Hey, what is the budget for 2026?") == ["budget", "2026"]


def test_malformed_envelope_fails_closed(tmp_path):
    (tmp_path / "DOC-009.json").write_text("{not json")
    with pytest.raises(IntegrityError, match="invalid envelope"):
        load_documents(secrets.token_bytes(32), tmp_path)


@pytest.mark.parametrize("question, doc_id", [
    ("how much vacation do I get", "DOC-002"),
    ("who do I contact for IT issues", "DOC-001"),
    ("can I work from home?", "DOC-001"),
    ("Hey, whats the budget this year", "DOC-003"),
])
def test_everyday_wording_finds_the_right_document(index, question, doc_id):
    assert index.search(question, ALL)[0].doc_id == doc_id


def test_sections_much_weaker_than_the_best_match_are_dropped(index):
    hits = index.search("how many sick days do I get", COMPANY)
    assert {p.doc_id for p in hits} == {"DOC-002"}  # not the handbook's unrelated "days"


def test_it_department_is_searchable_but_the_word_it_is_not():
    assert query_terms("is it raining") == ["raining"]
    assert query_terms("IT support") == ["itsupport", "support"]


def test_a_named_persons_record_ranks_their_own_section_first(index):
    hits = index.search("What is Alex Morgan's salary?", ALL)
    assert hits[0].doc_id == "DOC-005" and hits[0].heading == "Compensation"
    assert {p.doc_id for p in hits} == {"DOC-005"}


def test_people_and_sensitive_values_are_indexed(index):
    assert index.people["EMP-92841"] == frozenset({"alex", "morgan"})
    assert ("PAN", "ABCPM4821K") in index.sensitive["DOC-005"]


def test_hidden_values_cannot_steer_search(index):
    # "diabetes" is only inside Daniel's masked health note: it must not be searchable
    assert index.search("diabetes insulin", ALL) == []
    assert index.search("DEMO-ACC-772064", ALL) == []
