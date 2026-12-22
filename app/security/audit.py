"""Tamper-evident structured audit log (JSONL, local only).

Each record carries `prev_hmac` (the previous record's MAC) and its own
`hmac` = HMAC-SHA256(audit key, canonical JSON of the record without `hmac`).
Editing, deleting or reordering any record breaks the chain from that point;
`verify_chain()` reports the first broken record. The key is held in the
Keychain, so a party who can write the file but not read the key cannot
forge a consistent chain.

Deleting the newest records leaves a shorter chain that still verifies, so it
is detectable only against an anchor: the chain head (record count, last event
ID, last MAC, timestamp) copied somewhere the machine's administrator cannot
rewrite (a ticket, an e-mail, a WORM store). `check_anchor()` reports a log
that is shorter than the anchor, or that no longer holds the anchored record.
An anchor is an HMAC and counts only; it reveals nothing about the events.

Every record has the same fields (SIEM-friendly); unused ones are null.
Events raised while handling a request also carry the client's IP address
and browser (user agent), taken from the request by the web boundary.
Never recorded: questions, answers, document text, passwords, session
tokens, keys or sensitive values. Records carry identifiers, codes and
counts; the two free-text fields are masked before they are written, as a
second safety net.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from collections.abc import Iterator
from contextvars import ContextVar
from datetime import datetime
from pathlib import Path
from typing import TypedDict

from app import config
from app.security import privacy

GENESIS = "0" * 64
# The client of the request being handled: (IP address, user agent). Set by
# the web boundary for each request; (None, None) outside a request.
REQUEST_CLIENT: ContextVar[tuple[str | None, str | None]] = ContextVar("request_client", default=(None, None))
# Fields that can carry caller-influenced text; all others are internal codes.
FREE_TEXT_FIELDS = ("username", "detail", "user_agent")
UNRECORDED = "[unrecorded: masking unavailable]"

# Every event carries exactly these fields, in addition to event_id,
# timestamp, action, prev_hmac and hmac.
EVENT_FIELDS: dict[str, object] = {
    "user_id": None, "username": None, "role": None, "client_ip": None, "user_agent": None,
    "request_id": None, "document_ids": [],
    "access_decision": None, "sensitive_values_masked": None, "model": None, "status": None,
    "latency_ms": None, "detail": None,
}


def _canonical(rec: dict) -> bytes:
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _records(path: Path) -> Iterator[tuple[int, dict | None]]:
    """(line number, record) for each non-empty line; None if it is not valid UTF-8 JSON."""
    with path.open("rb") as f:
        for lineno, line in enumerate(f, 1):
            if line.strip():
                try:
                    yield lineno, json.loads(line)
                except ValueError:
                    yield lineno, None


class AuditLog:
    """Append-only writer. Call verify_chain() on the file before opening it."""

    def __init__(self, path: Path, key: bytes):
        self.path = path
        self._key = key
        self._lock = threading.Lock()
        # budget for events anyone can cause without signing in (see record_unauthenticated)
        self._anon_window, self._anon_used, self._anon_suppressed = 0.0, 0, 0
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(mode=0o600, exist_ok=True)
        os.chmod(path, 0o600)
        self._seq, self._prev = 0, GENESIS
        for _, rec in _records(path):
            if rec is not None:
                self._seq, self._prev = int(rec["event_id"].split("-")[1]), rec["hmac"]

    def _mac(self, rec: dict) -> str:
        return hmac.new(self._key, _canonical(rec), hashlib.sha256).hexdigest()

    def record(self, action: str, **fields) -> dict:
        unknown = set(fields) - set(EVENT_FIELDS)
        if unknown:
            raise ValueError(f"audit: unexpected fields {sorted(unknown)}")
        ip, agent = REQUEST_CLIENT.get()
        event = {**EVENT_FIELDS, "client_ip": ip, "user_agent": agent, **fields}
        for name in FREE_TEXT_FIELDS:
            if isinstance(event[name], str):
                text = event[name]
                if len(text) > config.AUDIT_TEXT_MAX:  # bounded before masking: caller-sized input costs nothing
                    text = text[:config.AUDIT_TEXT_MAX] + "…[truncated]"
                try:
                    event[name] = privacy.sanitise(text).text
                except privacy.PrivacyError:  # record the event, never the raw text
                    event[name] = UNRECORDED
        with self._lock:
            self._seq += 1
            rec = {"event_id": f"AUD-{self._seq:06d}",
                   "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
                   "action": action, **event, "prev_hmac": self._prev}
            rec["hmac"] = self._mac(rec)
            with self.path.open("a") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._prev = rec["hmac"]
            return rec

    def record_unauthenticated(self, action: str, **fields) -> dict | None:
        """Record an event anyone can cause without signing in, within a budget.

        Past config.AUDIT_ANON_LIMIT such events per window, they are counted
        instead of written one by one, so a flood cannot bloat the log or bury
        other events; the next event written carries the count. Nothing is lost
        silently: the count is chained like any other field.
        """
        with self._lock:
            now = time.monotonic()
            if now - self._anon_window >= config.AUDIT_ANON_WINDOW_S:
                self._anon_window, self._anon_used = now, 0
            if self._anon_used >= config.AUDIT_ANON_LIMIT:
                self._anon_suppressed += 1
                return None
            self._anon_used += 1
            suppressed, self._anon_suppressed = self._anon_suppressed, 0
        if suppressed:
            fields["detail"] = (f"{fields.get('detail') or ''} [+{suppressed} more unauthenticated requests "
                                f"counted, not recorded one by one: over {config.AUDIT_ANON_LIMIT} per "
                                f"{config.AUDIT_ANON_WINDOW_S} s]").strip()
        return self.record(action, **fields)

    def tail(self, n: int | None = 50) -> list[dict]:
        """The last n readable records (all of them if n is None), newest first."""
        with self._lock:
            recs = [rec for _, rec in _records(self.path) if rec is not None]
        return (recs if n is None else recs[-n:])[::-1]


class Anchor(TypedDict):
    records: int      # position of the head: how many records the chain held
    event_id: str
    hmac: str
    timestamp: str


class ChainStatus(TypedDict):
    valid: bool
    records: int                  # records verified (up to the first broken one)
    last_hmac: str | None         # MAC of the last record, if the chain is intact
    head: Anchor | None           # the last record, if the chain is intact and not empty
    broken_at_line: int | None
    reason: str | None


class AnchorStatus(TypedDict):
    ok: bool
    reason: str | None


def verify_chain(path: Path, key: bytes) -> ChainStatus:
    prev, count, head = GENESIS, 0, None
    if not path.exists():
        return ChainStatus(valid=True, records=0, last_hmac=prev, head=None, broken_at_line=None, reason=None)

    def broken(lineno: int, reason: str) -> ChainStatus:
        return ChainStatus(valid=False, records=count, last_hmac=None, head=None, broken_at_line=lineno,
                           reason=reason)

    for lineno, rec in _records(path):
        if not isinstance(rec, dict) or not isinstance(rec.get("hmac"), str):
            return broken(lineno, "unreadable record")
        mac = rec.pop("hmac")
        if rec.get("prev_hmac") != prev:
            return broken(lineno, "chain link mismatch")
        if not hmac.compare_digest(mac, hmac.new(key, _canonical(rec), hashlib.sha256).hexdigest()):
            return broken(lineno, "record MAC mismatch")
        prev, count = mac, count + 1
        head = Anchor(records=count, event_id=rec.get("event_id", ""), hmac=mac, timestamp=rec.get("timestamp", ""))
    return ChainStatus(valid=True, records=count, last_hmac=prev, head=head, broken_at_line=None, reason=None)


def format_anchor(head: Anchor) -> str:
    """One shell-safe token to copy: records/event_id/hmac/timestamp."""
    return f"{head['records']}/{head['event_id']}/{head['hmac']}/{head['timestamp']}"


def parse_anchor(text: str) -> Anchor:
    try:
        records, event_id, mac, timestamp = text.strip().split("/", 3)
        if int(records) < 1 or not event_id or len(mac) != 64 or not timestamp:
            raise ValueError
        bytes.fromhex(mac)
    except ValueError:
        raise ValueError("malformed anchor: expected records/event_id/hmac/timestamp") from None
    return Anchor(records=int(records), event_id=event_id, hmac=mac, timestamp=timestamp)


def check_anchor(path: Path, key: bytes, anchor: Anchor) -> AnchorStatus:
    """Does the log still contain the anchored record, at the anchored position?"""
    chain = verify_chain(path, key)
    if not chain["valid"]:
        return AnchorStatus(ok=False, reason=f"chain broken at line {chain['broken_at_line']}: {chain['reason']}")
    if chain["records"] < anchor["records"]:
        return AnchorStatus(ok=False, reason=f"log truncated: it holds {chain['records']} records, "
                                             f"the anchor was taken at {anchor['records']}")
    _, rec = next(r for i, r in enumerate(_records(path), 1) if i == anchor["records"])
    if not (hmac.compare_digest(rec["hmac"], anchor["hmac"]) and rec.get("event_id") == anchor["event_id"]
            and rec.get("timestamp") == anchor["timestamp"]):
        return AnchorStatus(ok=False, reason=f"record {anchor['records']} differs from the anchor: "
                                             "the log was rolled back or rewritten")
    return AnchorStatus(ok=True, reason=None)
