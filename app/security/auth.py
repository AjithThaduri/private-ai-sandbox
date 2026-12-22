"""Local authentication.

* Passwords: Argon2id (argon2-cffi defaults: t=3, m=64 MiB, p=4). Only hashes
  are stored (users.json, mode 0600). Demo passwords are set interactively
  at `make init` and are never in source code.
* Sessions: 256-bit random tokens in an HttpOnly, SameSite=Strict cookie. The
  server keeps only SHA-256(token) -> user, so tokens are not recoverable from
  memory dumps of the session table and never appear in logs. A session ends
  after SESSION_TTL_S in total, or after SESSION_IDLE_TTL_S without a request;
  an ended session behaves exactly like no session (401).
* The role and the linked employee ID are read from the server-side user
  record, never from the request.
* Brute force: 5 failures per username within 5 minutes locks it for 5 minutes.
* Unknown usernames still run a hash verification (uniform timing).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app import config

_ph = PasswordHasher()
_DUMMY_HASH = _ph.hash(secrets.token_hex(16))
LOCK_AFTER, LOCK_WINDOW_S = 5, 300
LOCK_TABLE_MAX = 10_000      # names tracked at once; beyond this every attempt waits
SESSIONS_PER_USER = 5        # a new sign-in beyond this ends the user's oldest session


@dataclass(frozen=True)
class User:
    user_id: str
    username: str
    role: str
    display_name: str
    employee_id: str | None = None  # links the account to its own personal record


class AccountsUnavailableError(RuntimeError):
    """The account file is missing or malformed."""


class UserStore:
    def __init__(self, path: Path):
        try:
            data = json.loads(path.read_text())
            self._users = {u["username"]: u for u in data["users"]}
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise AccountsUnavailableError(f"accounts unavailable: {path.name} ({type(e).__name__})") from None

    def exists(self, username: str) -> bool:
        return username in self._users

    def authenticate(self, username: str, password: str) -> User | None:
        rec = self._users.get(username)
        try:
            _ph.verify(rec["password_hash"] if rec else _DUMMY_HASH, password)
        except (VerificationError, InvalidHashError):  # includes VerifyMismatchError
            return None
        if rec is None:
            return None
        return User(rec["user_id"], rec["username"], rec["role"], rec.get("display_name", rec["username"]),
                    rec.get("employee_id"))

    @staticmethod
    def write(path: Path, users: list[dict]) -> None:
        recs = [{"user_id": u["user_id"], "username": u["username"], "role": u["role"],
                 "display_name": u["display_name"], "employee_id": u.get("employee_id"),
                 "password_hash": _ph.hash(u["password"])} for u in users]
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"users": recs}, f, indent=1)
        tmp.replace(path)


@dataclass
class _Session:
    user: User
    expires: float    # absolute end of life
    last_seen: float  # for the idle timeout


class SessionStore:
    def __init__(self, ttl_s: int = config.SESSION_TTL_S, idle_s: int = config.SESSION_IDLE_TTL_S):
        self._ttl, self._idle = ttl_s, idle_s
        self._sessions: dict[str, _Session] = {}
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self._bucket_key = secrets.token_bytes(32)  # per process; lock counts are not kept across restarts

    @staticmethod
    def _h(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def _ended(self, s: _Session, now: float) -> bool:
        return now > s.expires or now - s.last_seen > self._idle

    def create(self, user: User) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            for h in [h for h, s in self._sessions.items() if self._ended(s, now)]:
                del self._sessions[h]  # ended sessions are dropped, not only when presented
            mine = sorted((s.expires, h) for h, s in self._sessions.items() if s.user.username == user.username)
            for _, h in mine[:max(0, len(mine) - SESSIONS_PER_USER + 1)]:
                del self._sessions[h]  # beyond the cap, the oldest session ends
            self._sessions[self._h(token)] = _Session(user, now + self._ttl, now)
        return token

    def get(self, token: str | None) -> User | None:
        if not token or len(token) > 128:
            return None
        with self._lock:
            entry = self._sessions.get(self._h(token))
            if not entry:
                return None
            now = time.time()
            if self._ended(entry, now):
                del self._sessions[self._h(token)]
                return None
            entry.last_seen = now  # any request that presents a valid session counts as activity
            return entry.user

    def revoke(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._sessions.pop(self._h(token), None)

    # -- brute-force protection ------------------------------------------
    # Every attempt is counted atomically BEFORE the password is checked, so
    # parallel requests cannot exceed the limit. Successful login clears the
    # count. Every name, known or not, has its own count, so a locked name says
    # nothing about whether the account exists. Names are held as a keyed
    # digest (a password typed into the username box is never kept), and the
    # table is bounded: when it is full of live entries, every attempt waits.
    # Trade-off (documented): anyone who can reach the loopback port can lock
    # a known account for LOCK_WINDOW_S seconds.
    def _bucket(self, username: str) -> str:
        return hmac.new(self._bucket_key, username.encode(), hashlib.sha256).hexdigest()

    def try_attempt(self, username: str) -> bool:
        """Reserve one login attempt for `username`. False means: locked out."""
        key, now = self._bucket(username), time.time()
        with self._lock:
            recent = [t for t in self._failures.get(key, []) if now - t < LOCK_WINDOW_S]
            if len(recent) >= LOCK_AFTER:
                self._failures[key] = recent
                return False
            if key not in self._failures and len(self._failures) >= LOCK_TABLE_MAX:
                self._failures = {k: v for k, v in self._failures.items() if v and now - v[-1] < LOCK_WINDOW_S}
                if len(self._failures) >= LOCK_TABLE_MAX:
                    return False
            recent.append(now)
            self._failures[key] = recent
            return True

    def clear_failures(self, username: str) -> None:
        with self._lock:
            self._failures.pop(self._bucket(username), None)
