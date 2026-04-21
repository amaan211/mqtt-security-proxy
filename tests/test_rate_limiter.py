"""Unit tests for SlidingWindowRateLimiter."""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "proxy"))

from rate_limiter import SlidingWindowRateLimiter


class FakeClock:
    """Deterministic clock for testing."""
    def __init__(self, start: float = 0.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float):
        self.now += seconds


class TestBasicBehaviour:
    def test_allows_under_limit(self):
        clock = FakeClock()
        rl = SlidingWindowRateLimiter(3, 10.0, clock=clock)
        assert rl.allow("a") is True
        assert rl.allow("a") is True
        assert rl.allow("a") is True

    def test_rejects_at_limit(self):
        clock = FakeClock()
        rl = SlidingWindowRateLimiter(3, 10.0, clock=clock)
        for _ in range(3):
            rl.allow("a")
        assert rl.allow("a") is False

    def test_keys_are_independent(self):
        clock = FakeClock()
        rl = SlidingWindowRateLimiter(2, 10.0, clock=clock)
        assert rl.allow("a") is True
        assert rl.allow("a") is True
        assert rl.allow("a") is False
        # Different key still has full quota
        assert rl.allow("b") is True
        assert rl.allow("b") is True
        assert rl.allow("b") is False


class TestSlidingWindow:
    def test_events_expire(self):
        clock = FakeClock()
        rl = SlidingWindowRateLimiter(2, 10.0, clock=clock)

        assert rl.allow("x") is True   # t=0
        clock.advance(5)
        assert rl.allow("x") is True   # t=5
        assert rl.allow("x") is False  # t=5, at limit

        clock.advance(6)               # t=11 — first event (t=0) expired
        assert rl.allow("x") is True   # succeeds, only t=5 still in window

    def test_all_expire(self):
        clock = FakeClock()
        rl = SlidingWindowRateLimiter(1, 5.0, clock=clock)
        assert rl.allow("k") is True
        assert rl.allow("k") is False
        clock.advance(6)
        assert rl.allow("k") is True

    def test_boundary_exactly_at_window(self):
        clock = FakeClock(start=100.0)
        rl = SlidingWindowRateLimiter(1, 10.0, clock=clock)
        assert rl.allow("k") is True    # t=100
        clock.advance(10.0)             # t=110 — event at t=100 is exactly at cutoff
        # cutoff = 110 - 10 = 100, we evict <= cutoff, so t=100 is evicted
        assert rl.allow("k") is True


class TestCount:
    def test_count_reflects_window(self):
        clock = FakeClock()
        rl = SlidingWindowRateLimiter(10, 5.0, clock=clock)
        rl.allow("a")
        rl.allow("a")
        assert rl.count("a") == 2
        clock.advance(6)
        assert rl.count("a") == 0

    def test_count_unknown_key(self):
        rl = SlidingWindowRateLimiter(10, 5.0)
        assert rl.count("nonexistent") == 0


class TestReset:
    def test_reset_key(self):
        clock = FakeClock()
        rl = SlidingWindowRateLimiter(2, 10.0, clock=clock)
        rl.allow("a")
        rl.allow("a")
        assert rl.allow("a") is False
        rl.reset("a")
        assert rl.allow("a") is True

    def test_reset_all(self):
        clock = FakeClock()
        rl = SlidingWindowRateLimiter(1, 10.0, clock=clock)
        rl.allow("a")
        rl.allow("b")
        rl.reset_all()
        assert rl.allow("a") is True
        assert rl.allow("b") is True

    def test_reset_nonexistent_key(self):
        rl = SlidingWindowRateLimiter(5, 10.0)
        rl.reset("ghost")  # should not raise
