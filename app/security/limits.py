"""Per-user limit on questions (OWASP LLM10, unbounded consumption).

The model is one slow, shared resource, so one signed-in user must not be able
to flood it. Each user may have at most config.ASK_LIMIT questions admitted per
sliding config.ASK_WINDOW_S seconds, and at most one in flight at a time.
Refused attempts do not count against the window, so a client that backs off
as told recovers on time. State is in memory (it resets with the process) and
is bounded by the number of accounts: only signed-in users reach it.

    try:
        with limiter.slot(user_id):
            ...  # call the model
    except RateLimited as e:
        ...  # HTTP 429 with Retry-After: e.retry_after_s

The slot is released on every exit path, exceptions included.
"""

from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from app import config


class RateLimited(Exception):
    def __init__(self, reason: str, retry_after_s: int):
        super().__init__(reason)
        self.reason = reason
        self.retry_after_s = retry_after_s


class QuestionLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._admitted: dict[str, deque[float]] = defaultdict(deque)
        self._in_flight: set[str] = set()
        self._lock = threading.Lock()  # uvicorn runs sync endpoints in a thread pool

    @contextmanager
    def slot(self, user_id: str) -> Iterator[None]:
        """Hold the user's one in-flight slot, or raise RateLimited."""
        self._admit(user_id)
        try:
            yield
        finally:
            with self._lock:
                self._in_flight.discard(user_id)

    def _admit(self, user_id: str) -> None:
        now = self._clock()
        with self._lock:
            if user_id in self._in_flight:
                raise RateLimited("one question is already being answered", 1)
            times = self._admitted[user_id]
            while times and now - times[0] >= config.ASK_WINDOW_S:
                times.popleft()
            if len(times) >= config.ASK_LIMIT:
                raise RateLimited(f"limit of {config.ASK_LIMIT} questions per {config.ASK_WINDOW_S} s",
                                  math.ceil(times[0] + config.ASK_WINDOW_S - now))
            times.append(now)
            self._in_flight.add(user_id)
