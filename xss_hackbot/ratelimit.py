"""Per-host request pacing (token reservations, thread-safe)."""
from __future__ import annotations

import threading
import time
from collections import defaultdict


class PerHostLimiter:
    """Reserve a slot per host so the average rate never exceeds *rps*.

    Example: PerHostLimiter(5.0) => one request every 0.2s per host, no matter
    how many worker threads are running. Lower it to the program's limit.
    """

    def __init__(self, rps: float = 5.0):
        self.rps = max(0.1, float(rps))
        self.interval = 1.0 / self.rps
        self._lock = threading.Lock()
        self._next: dict[str, float] = defaultdict(float)

    def acquire(self, host: str) -> float:
        """Block until the call for *host* is allowed. Returns seconds waited."""
        host = (host or "").lower()
        with self._lock:
            now = time.monotonic()
            slot = self._next.get(host, 0.0)
            wait = slot - now
            if wait < 0:
                wait = 0.0
                self._next[host] = now + self.interval
            else:
                self._next[host] = slot + self.interval
        if wait > 0:
            time.sleep(wait)
        return wait

    def reset(self) -> None:
        with self._lock:
            self._next.clear()
