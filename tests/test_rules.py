"""Unit tests for the detection rules engine."""

import struct
import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "proxy"))

from config import ProxyConfig
from mqtt_parser import (
    ConnectPacket,
    MQTTPacket,
    PacketType,
    PublishPacket,
    SubscribePacket,
)
from rules import Action, RulesEngine, Verdict


# ── Helpers ──────────────────────────────────────────────────────────────────

class FakeClock:
    def __init__(self, start: float = 0.0):
        self.now = start
    def __call__(self) -> float:
        return self.now
    def advance(self, seconds: float):
        self.now += seconds


def _make_connect(client_id: str = "c1", username=None, password=None) -> ConnectPacket:
    return ConnectPacket(
        packet_type=PacketType.CONNECT,
        flags=0,
        remaining_length=0,
        payload=b"",
        protocol_name="MQTT",
        protocol_level=4,
        connect_flags=0x02,
        keep_alive=60,
        client_id=client_id,
        username=username,
        password=password,
    )


def _make_publish(
    topic: str = "a/b",
    data: bytes = b"hello",
    qos: int = 0,
) -> PublishPacket:
    return PublishPacket(
        packet_type=PacketType.PUBLISH,
        flags=(qos << 1),
        remaining_length=0,
        payload=b"",
        topic=topic,
        packet_id=1 if qos > 0 else None,
        qos=qos,
        retain=False,
        dup=False,
        publish_payload=data,
    )


def _make_pingreq() -> MQTTPacket:
    return MQTTPacket(
        packet_type=PacketType.PINGREQ,
        flags=0,
        remaining_length=0,
        payload=b"\xc0\x00",
    )


# ── CONNECT flood ────────────────────────────────────────────────────────────

class TestConnectFlood:
    def test_allows_under_threshold(self):
        clock = FakeClock()
        cfg = ProxyConfig(connect_max=3, connect_window=10.0)
        engine = RulesEngine(cfg, clock=clock)
        pkt = _make_connect()

        for _ in range(3):
            v = engine.evaluate(pkt, client_ip="10.0.0.1")
            assert v.action == Action.ACCEPT

    def test_blocks_at_threshold(self):
        clock = FakeClock()
        cfg = ProxyConfig(connect_max=3, connect_window=10.0)
        engine = RulesEngine(cfg, clock=clock)
        pkt = _make_connect()

        for _ in range(3):
            engine.evaluate(pkt, client_ip="10.0.0.1")

        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.REJECT
        assert v.rule == "connect_flood"

    def test_different_ips_independent(self):
        clock = FakeClock()
        cfg = ProxyConfig(connect_max=1, connect_window=10.0)
        engine = RulesEngine(cfg, clock=clock)
        pkt = _make_connect()

        assert engine.evaluate(pkt, client_ip="1.1.1.1").action == Action.ACCEPT
        assert engine.evaluate(pkt, client_ip="2.2.2.2").action == Action.ACCEPT

    def test_window_expiry_allows_again(self):
        clock = FakeClock()
        cfg = ProxyConfig(connect_max=1, connect_window=5.0)
        engine = RulesEngine(cfg, clock=clock)
        pkt = _make_connect()

        engine.evaluate(pkt, client_ip="10.0.0.1")
        assert engine.evaluate(pkt, client_ip="10.0.0.1").action == Action.REJECT

        clock.advance(6.0)
        assert engine.evaluate(pkt, client_ip="10.0.0.1").action == Action.ACCEPT


# ── PUBLISH flood ────────────────────────────────────────────────────────────

class TestPublishFlood:
    def test_allows_under_threshold(self):
        clock = FakeClock()
        cfg = ProxyConfig(publish_max=5, publish_window=10.0)
        engine = RulesEngine(cfg, clock=clock)
        pkt = _make_publish()

        for _ in range(5):
            v = engine.evaluate(pkt, client_ip="10.0.0.1", client_id="sensor-1")
            assert v.action == Action.ACCEPT

    def test_blocks_at_threshold(self):
        clock = FakeClock()
        cfg = ProxyConfig(publish_max=5, publish_window=10.0)
        engine = RulesEngine(cfg, clock=clock)
        pkt = _make_publish()

        for _ in range(5):
            engine.evaluate(pkt, client_ip="10.0.0.1", client_id="sensor-1")

        v = engine.evaluate(pkt, client_ip="10.0.0.1", client_id="sensor-1")
        assert v.action == Action.REJECT
        assert v.rule == "publish_flood"

    def test_keyed_by_client_id(self):
        clock = FakeClock()
        cfg = ProxyConfig(publish_max=1, publish_window=10.0)
        engine = RulesEngine(cfg, clock=clock)
        pkt = _make_publish()

        engine.evaluate(pkt, client_ip="10.0.0.1", client_id="c1")
        # Same IP, different client_id — still allowed
        v = engine.evaluate(pkt, client_ip="10.0.0.1", client_id="c2")
        assert v.action == Action.ACCEPT

    def test_falls_back_to_ip_when_no_client_id(self):
        clock = FakeClock()
        cfg = ProxyConfig(publish_max=1, publish_window=10.0)
        engine = RulesEngine(cfg, clock=clock)
        pkt = _make_publish()

        engine.evaluate(pkt, client_ip="10.0.0.1", client_id="")
        v = engine.evaluate(pkt, client_ip="10.0.0.1", client_id="")
        assert v.action == Action.REJECT


# ── Auth brute-force ─────────────────────────────────────────────────────────

class TestAuthBruteForce:
    def test_allows_under_threshold(self):
        clock = FakeClock()
        cfg = ProxyConfig(auth_fail_max=3, auth_fail_window=60.0)
        engine = RulesEngine(cfg, clock=clock)

        for _ in range(3):
            v = engine.record_auth_failure("10.0.0.1")
            assert v.action == Action.ACCEPT

    def test_blocks_at_threshold(self):
        clock = FakeClock()
        cfg = ProxyConfig(auth_fail_max=3, auth_fail_window=60.0)
        engine = RulesEngine(cfg, clock=clock)

        for _ in range(3):
            engine.record_auth_failure("10.0.0.1")

        v = engine.record_auth_failure("10.0.0.1")
        assert v.action == Action.REJECT
        assert v.rule == "auth_brute_force"

    def test_window_expiry(self):
        clock = FakeClock()
        cfg = ProxyConfig(auth_fail_max=1, auth_fail_window=10.0)
        engine = RulesEngine(cfg, clock=clock)

        engine.record_auth_failure("10.0.0.1")
        assert engine.record_auth_failure("10.0.0.1").action == Action.REJECT

        clock.advance(11.0)
        assert engine.record_auth_failure("10.0.0.1").action == Action.ACCEPT

    def test_different_ips_independent(self):
        clock = FakeClock()
        cfg = ProxyConfig(auth_fail_max=1, auth_fail_window=60.0)
        engine = RulesEngine(cfg, clock=clock)

        engine.record_auth_failure("10.0.0.1")
        # Different IP still has quota
        v = engine.record_auth_failure("10.0.0.2")
        assert v.action == Action.ACCEPT


# ── Oversized payload ────────────────────────────────────────────────────────

class TestOversizedPayload:
    def test_allows_normal_payload(self):
        cfg = ProxyConfig(max_payload_bytes=1024)
        engine = RulesEngine(cfg)
        pkt = _make_publish(data=b"x" * 1024)
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.ACCEPT

    def test_blocks_oversized(self):
        cfg = ProxyConfig(max_payload_bytes=1024)
        engine = RulesEngine(cfg)
        pkt = _make_publish(data=b"x" * 1025)
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.REJECT
        assert v.rule == "oversized_payload"

    def test_empty_payload_ok(self):
        cfg = ProxyConfig(max_payload_bytes=0)
        engine = RulesEngine(cfg)
        pkt = _make_publish(data=b"")
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.ACCEPT


# ── Topic abuse ──────────────────────────────────────────────────────────────

class TestTopicAbuse:
    def test_normal_topic_ok(self):
        engine = RulesEngine(ProxyConfig(max_topic_depth=5))
        pkt = _make_publish(topic="home/livingroom/temp")
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.ACCEPT

    def test_wildcard_hash_blocked(self):
        engine = RulesEngine(ProxyConfig(block_wildcard_publish=True))
        pkt = _make_publish(topic="sensors/#")
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.REJECT
        assert v.rule == "topic_wildcard"

    def test_wildcard_plus_blocked(self):
        engine = RulesEngine(ProxyConfig(block_wildcard_publish=True))
        pkt = _make_publish(topic="sensors/+/temp")
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.REJECT
        assert v.rule == "topic_wildcard"

    def test_wildcard_allowed_when_disabled(self):
        engine = RulesEngine(ProxyConfig(block_wildcard_publish=False))
        pkt = _make_publish(topic="sensors/#")
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.ACCEPT

    def test_excessive_depth_blocked(self):
        engine = RulesEngine(ProxyConfig(max_topic_depth=3))
        pkt = _make_publish(topic="a/b/c/d")  # depth 4
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.REJECT
        assert v.rule == "topic_depth"

    def test_exactly_at_max_depth_ok(self):
        engine = RulesEngine(ProxyConfig(max_topic_depth=3))
        pkt = _make_publish(topic="a/b/c")  # depth 3
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.ACCEPT


# ── Malformed packet (static check) ─────────────────────────────────────────

class TestMalformed:
    def test_returns_reject(self):
        v = RulesEngine.check_malformed("bad remaining length", "10.0.0.1")
        assert v.action == Action.REJECT
        assert v.rule == "malformed_packet"
        assert "bad remaining length" in v.reason


# ── evaluate() dispatching ───────────────────────────────────────────────────

class TestEvaluateDispatch:
    def test_non_publish_non_connect_accepted(self):
        engine = RulesEngine()
        pkt = _make_pingreq()
        v = engine.evaluate(pkt, client_ip="10.0.0.1")
        assert v.action == Action.ACCEPT

    def test_first_reject_wins(self):
        """If both publish flood AND oversized trigger, we get the first one."""
        clock = FakeClock()
        cfg = ProxyConfig(publish_max=1, publish_window=10.0, max_payload_bytes=10)
        engine = RulesEngine(cfg, clock=clock)

        # First publish uses the publish quota
        big = _make_publish(data=b"x" * 100)
        engine.evaluate(big, client_ip="10.0.0.1", client_id="c")

        # Second publish — flood fires before payload check
        v = engine.evaluate(big, client_ip="10.0.0.1", client_id="c")
        assert v.action == Action.REJECT
        assert v.rule == "publish_flood"

    def test_publish_checks_all_rules(self):
        """A PUBLISH that passes flood but fails payload should still reject."""
        cfg = ProxyConfig(publish_max=100, publish_window=10.0, max_payload_bytes=5)
        engine = RulesEngine(cfg)
        pkt = _make_publish(data=b"x" * 10)
        v = engine.evaluate(pkt, client_ip="10.0.0.1", client_id="c")
        assert v.action == Action.REJECT
        assert v.rule == "oversized_payload"
