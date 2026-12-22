"""In-process sliding-window rate limiter.

Good for a single backend process (the default deployment). Running several replicas needs a
shared store such as Redis instead.
"""
from __future__ import annotations

import math
import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._last_sweep = time.monotonic()

    def hit(self, key: str) -> tuple[bool, int]:
        """Records one request for ``key``. Returns (allowed, retry_after_seconds)."""
        if self.limit <= 0:
            return True, 0
        now = time.monotonic()
        with self._lock:
            self._sweep(now)
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False, max(1, math.ceil(self.window - (now - q[0])))
            q.append(now)
            return True, 0

    def _sweep(self, now: float) -> None:
        # Drop idle keys now and then so many distinct IPs cannot grow memory without bound.
        if now - self._last_sweep < self.window:
            return
        self._last_sweep = now
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] >= self.window]:
            del self._hits[k]
