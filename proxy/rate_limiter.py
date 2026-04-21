"""Sliding-window rate limiter.

Uses a per-key deque of timestamps.  `allow()` evicts entries older than
the window, then checks whether the count is under the limit.  O(evicted)
amortised per call — fine for the traffic volumes an MQTT proxy sees.
"""

from collections import defaultdict, deque
import time as _time


class SlidingWindowRateLimiter:
    """Rate limiter keyed by an arbitrary string (IP, client-id, etc.).

    Parameters
    ----------
    max_count : int
        Maximum number of events allowed inside *window_seconds*.
    window_seconds : float
        Length of the sliding window.
    clock : callable, optional
        Monotonic clock function — injectable for deterministic tests.
    """

    def __init__(
        self,
        max_count: int,
        window_seconds: float,
        clock=None,
    ):
        self.max_count = max_count
        self.window_seconds = window_seconds
        self._clock = clock or _time.monotonic
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def _evict(self, key: str, now: float) -> None:
        bucket = self._buckets[key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def allow(self, key: str) -> bool:
        """Record an event for *key* and return True if under the limit."""
        now = self._clock()
        self._evict(key, now)
        bucket = self._buckets[key]
        if len(bucket) >= self.max_count:
            return False
        bucket.append(now)
        return True

    def count(self, key: str) -> int:
        """Return the current event count for *key* within the window."""
        now = self._clock()
        self._evict(key, now)
        return len(self._buckets[key])

    def reset(self, key: str) -> None:
        """Clear all recorded events for *key*."""
        self._buckets.pop(key, None)

    def reset_all(self) -> None:
        """Clear all state."""
        self._buckets.clear()
