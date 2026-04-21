"""Unit tests for StatsCollector."""

import sys
import os
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "proxy"))

from stats import StatsCollector


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float):
        self.now += seconds


class TestTotals:
    def test_initial_state(self):
        s = StatsCollector()
        st = s.get_stats()
        assert st["totals"]["packets_forwarded"] == 0
        assert st["totals"]["packets_blocked"] == 0
        assert st["totals"]["connections_opened"] == 0
        assert st["totals"]["connections_closed"] == 0
        assert st["totals"]["active_connections"] == 0
        assert st["blocks_by_rule"] == {}
        assert st["forwarded_by_type"] == {}
        assert st["series"] == []
        assert st["alerts"] == []

    def test_record_forwarded(self):
        s = StatsCollector(clock=FakeClock())
        s.record_forwarded("PUBLISH")
        s.record_forwarded("PUBLISH")
        s.record_forwarded("CONNECT")
        st = s.get_stats()
        assert st["totals"]["packets_forwarded"] == 3
        assert st["forwarded_by_type"] == {"PUBLISH": 2, "CONNECT": 1}

    def test_record_forwarded_no_type(self):
        s = StatsCollector(clock=FakeClock())
        s.record_forwarded()
        st = s.get_stats()
        assert st["totals"]["packets_forwarded"] == 1
        assert st["forwarded_by_type"] == {}

    def test_record_blocked(self):
        s = StatsCollector(clock=FakeClock())
        s.record_blocked("connect_flood", "10.0.0.1", "too many connects")
        s.record_blocked("connect_flood", "10.0.0.1", "too many connects")
        s.record_blocked("oversized_payload", "10.0.0.2", "too big")
        st = s.get_stats()
        assert st["totals"]["packets_blocked"] == 3
        assert st["blocks_by_rule"] == {"connect_flood": 2, "oversized_payload": 1}

    def test_connections(self):
        s = StatsCollector()
        s.record_connection_opened()
        s.record_connection_opened()
        assert s.get_stats()["totals"]["active_connections"] == 2
        s.record_connection_closed()
        st = s.get_stats()
        assert st["totals"]["active_connections"] == 1
        assert st["totals"]["connections_opened"] == 2
        assert st["totals"]["connections_closed"] == 1

    def test_active_connections_floor_zero(self):
        s = StatsCollector()
        s.record_connection_closed()
        s.record_connection_closed()
        assert s.get_stats()["totals"]["active_connections"] == 0


class TestTimeSeries:
    def test_single_second_bucket(self):
        clock = FakeClock(1000.0)
        s = StatsCollector(clock=clock)
        s.record_forwarded("PUBLISH")
        s.record_forwarded("PUBLISH")
        s.record_blocked("flood", "1.1.1.1")
        st = s.get_stats()
        assert len(st["series"]) == 1
        assert st["series"][0] == {"t": 1000, "forwarded": 2, "blocked": 1}

    def test_multiple_seconds(self):
        clock = FakeClock(1000.0)
        s = StatsCollector(clock=clock)
        s.record_forwarded()
        clock.advance(1)
        s.record_blocked("x", "1.1.1.1")
        clock.advance(1)
        s.record_forwarded()
        s.record_forwarded()
        st = s.get_stats()
        assert len(st["series"]) == 3
        assert st["series"][0] == {"t": 1000, "forwarded": 1, "blocked": 0}
        assert st["series"][1] == {"t": 1001, "forwarded": 0, "blocked": 1}
        assert st["series"][2] == {"t": 1002, "forwarded": 2, "blocked": 0}

    def test_old_buckets_pruned(self):
        clock = FakeClock(1000.0)
        s = StatsCollector(history_seconds=5, clock=clock)
        s.record_forwarded()           # t=1000
        clock.advance(3)
        s.record_forwarded()           # t=1003
        clock.advance(3)
        s.record_forwarded()           # t=1006 — t=1000 is now >5s old

        st = s.get_stats()
        timestamps = [b["t"] for b in st["series"]]
        assert 1000 not in timestamps  # pruned
        assert 1003 in timestamps
        assert 1006 in timestamps

    def test_pruning_on_get_stats(self):
        clock = FakeClock(1000.0)
        s = StatsCollector(history_seconds=3, clock=clock)
        s.record_forwarded()           # t=1000
        clock.advance(10)              # now 1010
        st = s.get_stats()             # should prune t=1000
        assert st["series"] == []


class TestAlerts:
    def test_alerts_recorded(self):
        clock = FakeClock(1000.0)
        s = StatsCollector(clock=clock)
        s.record_blocked("connect_flood", "10.0.0.1", "too many")
        alerts = s.get_stats()["alerts"]
        assert len(alerts) == 1
        assert alerts[0]["ts"] == 1000.0
        assert alerts[0]["rule"] == "connect_flood"
        assert alerts[0]["client_ip"] == "10.0.0.1"
        assert alerts[0]["reason"] == "too many"

    def test_alerts_capped(self):
        s = StatsCollector(max_alerts=3, clock=FakeClock())
        for i in range(5):
            s.record_blocked(f"rule-{i}", "1.1.1.1")
        alerts = s.get_stats()["alerts"]
        assert len(alerts) == 3
        # Oldest (rule-0, rule-1) should have been evicted
        assert alerts[0]["rule"] == "rule-2"
        assert alerts[2]["rule"] == "rule-4"

    def test_alert_order(self):
        clock = FakeClock(1000.0)
        s = StatsCollector(clock=clock)
        s.record_blocked("a", "1.1.1.1")
        clock.advance(1)
        s.record_blocked("b", "2.2.2.2")
        alerts = s.get_stats()["alerts"]
        assert alerts[0]["ts"] < alerts[1]["ts"]
        assert alerts[0]["rule"] == "a"
        assert alerts[1]["rule"] == "b"


class TestThreadSafety:
    def test_concurrent_writes(self):
        clock = FakeClock(1000.0)
        s = StatsCollector(clock=clock)
        errors = []

        def writer_fwd():
            try:
                for _ in range(500):
                    s.record_forwarded("PUBLISH")
            except Exception as e:
                errors.append(e)

        def writer_blk():
            try:
                for _ in range(500):
                    s.record_blocked("flood", "1.1.1.1", "reason")
            except Exception as e:
                errors.append(e)

        def writer_conn():
            try:
                for _ in range(200):
                    s.record_connection_opened()
                for _ in range(200):
                    s.record_connection_closed()
            except Exception as e:
                errors.append(e)

        threads = [
            threading.Thread(target=writer_fwd),
            threading.Thread(target=writer_blk),
            threading.Thread(target=writer_conn),
            threading.Thread(target=writer_fwd),
            threading.Thread(target=writer_blk),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert errors == []
        st = s.get_stats()
        assert st["totals"]["packets_forwarded"] == 1000
        assert st["totals"]["packets_blocked"] == 1000
        assert st["totals"]["connections_opened"] == 200
        assert st["totals"]["connections_closed"] == 200
        assert st["totals"]["active_connections"] == 0


class TestGetStatsSnapshot:
    def test_returns_plain_dicts(self):
        """get_stats() must return JSON-serialisable plain types."""
        import json
        clock = FakeClock(1000.0)
        s = StatsCollector(clock=clock)
        s.record_forwarded("CONNECT")
        s.record_blocked("flood", "1.1.1.1", "reason")
        s.record_connection_opened()
        # Should not raise
        out = json.dumps(s.get_stats())
        assert isinstance(out, str)
