"""Authorised keyword retrieval over masked documents.

* In-memory SQLite FTS5 index (BM25 ranking, Porter stemming). Nothing is
  written to disk.
* Authorisation is applied INSIDE the query (doc_id IN allowed set), so
  unauthorised passages are never returned. (FTS5 computes BM25 term
  statistics over the whole index, so the scores of readable passages are
  influenced by the other documents; scores are never shown to anyone.)
* Sensitive values are masked in the searchable text, so a question can never
  match on a hidden value ("does Daniel have diabetes?") and learn it from
  which sections come back. The unmasked text is kept separately in memory and
  masked per reader before it reaches the model (see pipeline).
* Every returned passage is re-checked against the caller's allowed set
  (defence in depth); a mismatch raises and the request fails closed.
* A relevance threshold avoids sending weakly related passages to the model;
  below it the controlled "not found" answer is returned without inference.
* Everyday words are widened to the vocabulary documents use ("vacation" also
  searches "leave"), so natural questions find the right section.
"""

from __future__ import annotations

import re
import sqlite3
import threading
from dataclasses import dataclass

from app import config
from app.documents.storage import Document
from app.security import privacy

# Words of two or more letters only: the tokenizer drops single characters.
STOPWORDS = frozenset("""
about an and any are as at be by can could do does for from get give has have how in is it its
know list many me much my of on or our please show tell that the their there this to us was we what
whats when where which who why will with would you your should im am did ok
hey hi hello thanks thank pls kindly need want like just also currently current
""".split())

# Everyday word -> the words documents use for it. A term matches a section if
# any alternative does; coverage still counts the question's own terms.
SYNONYMS: dict[str, tuple[str, ...]] = {
    **dict.fromkeys(("vacation", "vacations", "holiday", "holidays", "pto"), ("leave",)),
    **dict.fromkeys(("wfh", "home", "remote"), ("remotely", "hybrid", "remote")),
    **dict.fromkeys(("salary", "salaries", "pay", "ctc"), ("salary", "compensation")),
    **dict.fromkeys(("money", "funding", "funds", "fund", "spend"), ("budget", "funding", "receives")),
    **dict.fromkeys(("contact", "reach", "helpdesk", "support"), ("helpdesk", "support", "contact")),
    **dict.fromkeys(("year", "yearly", "annual"), ("annual", "year")),
    **dict.fromkeys(("ill", "illness", "unwell"), ("sick",)),
    **dict.fromkeys(("maternity", "paternity"), ("parental",)),
    **dict.fromkeys(("laptop", "computer", "device"), ("laptop", "device", "equipment")),
}

MIN_COVERAGE = 0.5      # share of the question's significant terms found in a section
MIN_MATCHED_TERMS = 2   # ...or at least this many (long questions)
KEEP_SHARE = 0.75       # sections far weaker than the best match are not sent (or cited)


class AccessViolationError(RuntimeError):
    """Retrieval returned a passage outside the caller's allowed documents."""


@dataclass(frozen=True)
class Passage:
    doc_id: str
    title: str
    classification: str
    heading: str
    text: str
    coverage: float


def _chunks(doc: Document) -> list[tuple[str, str]]:
    """Split on '## ' headings; the H1 line is folded into the title."""
    parts = re.split(r"(?m)^## +", doc.body)
    out = []
    for part in parts[1:]:
        heading, _, text = part.partition("\n")
        if text.strip():
            out.append((heading.strip(), text.strip()))
    return out


def query_terms(text: str) -> list[str]:
    text = re.sub(r"\bIT\b", "itsupport", text)  # "IT" (the department) is not the stopword "it"
    words = re.findall(r"[A-Za-z][A-Za-z0-9]+|\d+(?:\.\d+)?", text.lower())
    seen, terms = set(), []
    for w in words:
        if w not in STOPWORDS and w not in seen and len(w) > 1:
            seen.add(w)
            terms.append(w)
    return terms[:12]


def _match(term: str) -> str:
    """FTS5 expression for one question term and the document words it stands for."""
    alts = ("it",) if term == "itsupport" else (term, *SYNONYMS.get(term, ()))
    return " OR ".join(f'"{a}"' for a in dict.fromkeys(alts))


class Index:
    def __init__(self, docs: list[Document]):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._db.execute(
            "CREATE VIRTUAL TABLE chunks USING fts5(doc_id UNINDEXED, classification UNINDEXED, "
            "title, heading, body, tokenize='porter unicode61')")
        # Kept in memory only. people: whose name is whose (to tell "my salary"
        # from a colleague's); sensitive: every sensitive value per document,
        # for the last-line check on answers.
        self.people: dict[str, frozenset[str]] = {}
        self.sensitive: dict[str, frozenset[tuple[str, str]]] = {}
        self._text: dict[int, str] = {}  # rowid -> unmasked section text
        for doc in docs:
            self.sensitive[doc.id] = frozenset(privacy.find(doc.body))
            if doc.subject:
                names = re.findall(r"(?m)^Employee:\s*(.+?)\s*$", doc.body)
                self.people[doc.subject] = frozenset(w for n in names for w in n.lower().split() if len(w) > 2)
            for heading, text in _chunks(doc):
                cur = self._db.execute("INSERT INTO chunks VALUES (?,?,?,?,?)",
                                       (doc.id, doc.classification, doc.title, heading, privacy.sanitise(text).text))
                self._text[cur.lastrowid] = text
        self._db.commit()

    def search(self, question: str, allowed: frozenset[str],
               limit: int = config.CONTEXT_CHUNKS) -> list[Passage]:
        terms = query_terms(question)
        if not terms or not allowed:
            return []
        placeholders = ",".join("?" * len(allowed))
        ids = sorted(allowed)
        hits: dict[int, int] = {}
        with self._lock:
            # per-term match sets -> coverage (fraction of query terms present)
            for t in terms:
                rows = self._db.execute(
                    f"SELECT rowid FROM chunks WHERE chunks MATCH ? AND doc_id IN ({placeholders})",  # nosec B608 - only "?" marks interpolated; values bound
                    [_match(t), *ids]).fetchall()
                for (rid,) in rows:
                    hits[rid] = hits.get(rid, 0) + 1
            if not hits:
                return []
            any_q = " OR ".join(_match(t) for t in terms)
            ranked = self._db.execute(
                f"SELECT rowid, doc_id, classification, title, heading, bm25(chunks) FROM chunks "  # nosec B608 - only "?" marks interpolated; values bound
                f"WHERE chunks MATCH ? AND doc_id IN ({placeholders}) ORDER BY bm25(chunks) LIMIT 12",
                [any_q, *ids]).fetchall()
        passages = []
        for rid, doc_id, cls, title, heading, _score in ranked:
            matched = hits.get(rid, 0)
            cov = matched / len(terms)
            if cov >= MIN_COVERAGE or matched >= MIN_MATCHED_TERMS:
                passages.append(Passage(doc_id, title, cls, heading, self._text[rid], round(cov, 2)))
        passages.sort(key=lambda p: -p.coverage)  # stable: keeps BM25 order within equal coverage
        best = passages[0].coverage if passages else 0
        result = [p for p in passages if p.coverage >= best * KEEP_SHARE][:limit]
        for p in result:  # defence in depth
            if p.doc_id not in allowed:
                raise AccessViolationError(f"retrieval returned unauthorised document {p.doc_id}")
        return result
