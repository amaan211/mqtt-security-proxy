"""Detection rules engine.

Each rule inspects a parsed MQTTPacket (plus connection metadata) and
returns a Verdict.  The RulesEngine runs every rule and returns the
first REJECT it finds, or ACCEPT if all rules pass.

Rules implemented (per CLAUDE.md):
  1. CONNECT flood        — too many CONNECTs from same IP
  2. PUBLISH flood        — rapid-fire PUBLISHes from same client
  3. Auth brute-force     — repeated failed CONNECTs (bad credentials)
  4. Oversized payload    — PUBLISH payload exceeding max size
  5. Malformed packet     — parser already raised MQTTParseError; this
                            rule is called explicitly for that path
  6. Topic abuse          — wildcard publish or excessively deep topics
"""

from dataclasses import dataclass
from enum import Enum, auto

from config import ProxyConfig, DEFAULT_CONFIG
from mqtt_parser import (
    ConnectPacket,
    MQTTPacket,
    PacketType,
    PublishPacket,
)
from rate_limiter import SlidingWindowRateLimiter


class Action(Enum):
    ACCEPT = auto()
    REJECT = auto()


@dataclass
class Verdict:
    action: Action
    rule: str  # which rule triggered (empty string for ACCEPT)
    reason: str = ""


ACCEPT = Verdict(Action.ACCEPT, "")


class RulesEngine:
    """Stateful rules engine — create one per proxy instance."""

    def __init__(self, config: ProxyConfig | None = None, clock=None):
        self.cfg = config or DEFAULT_CONFIG

        self._connect_limiter = SlidingWindowRateLimiter(
            self.cfg.connect_max, self.cfg.connect_window, clock=clock,
        )
        self._publish_limiter = SlidingWindowRateLimiter(
            self.cfg.publish_max, self.cfg.publish_window, clock=clock,
        )
        self._auth_fail_limiter = SlidingWindowRateLimiter(
            self.cfg.auth_fail_max, self.cfg.auth_fail_window, clock=clock,
        )

    # ------------------------------------------------------------------
    # Individual rules
    # ------------------------------------------------------------------

    def check_connect_flood(self, client_ip: str) -> Verdict:
        if not self._connect_limiter.allow(client_ip):
            return Verdict(
                Action.REJECT,
                "connect_flood",
                f"CONNECT flood from {client_ip}",
            )
        return ACCEPT

    def check_publish_flood(self, client_id: str) -> Verdict:
        if not self._publish_limiter.allow(client_id):
            return Verdict(
                Action.REJECT,
                "publish_flood",
                f"PUBLISH flood from client {client_id}",
            )
        return ACCEPT

    def record_auth_failure(self, client_ip: str) -> Verdict:
        """Call when the broker returns CONNACK with a non-zero code."""
        if not self._auth_fail_limiter.allow(client_ip):
            return Verdict(
                Action.REJECT,
                "auth_brute_force",
                f"Auth brute-force from {client_ip}",
            )
        return ACCEPT

    def check_payload_size(self, packet: PublishPacket) -> Verdict:
        if len(packet.publish_payload) > self.cfg.max_payload_bytes:
            return Verdict(
                Action.REJECT,
                "oversized_payload",
                f"Payload {len(packet.publish_payload)} bytes exceeds "
                f"limit {self.cfg.max_payload_bytes}",
            )
        return ACCEPT

    def check_topic_abuse(self, packet: PublishPacket) -> Verdict:
        topic = packet.topic

        # Block wildcards in PUBLISH topics (wildcards are only valid in
        # SUBSCRIBE topic filters, never in PUBLISH topic names).
        if self.cfg.block_wildcard_publish and ("#" in topic or "+" in topic):
            return Verdict(
                Action.REJECT,
                "topic_wildcard",
                f"Wildcard in PUBLISH topic: {topic}",
            )

        # Excessive topic depth
        depth = topic.count("/") + 1
        if depth > self.cfg.max_topic_depth:
            return Verdict(
                Action.REJECT,
                "topic_depth",
                f"Topic depth {depth} exceeds limit {self.cfg.max_topic_depth}",
            )

        return ACCEPT

    @staticmethod
    def check_malformed(error_message: str, client_ip: str) -> Verdict:
        """Called when the parser raises MQTTParseError."""
        return Verdict(
            Action.REJECT,
            "malformed_packet",
            f"Malformed packet from {client_ip}: {error_message}",
        )

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def evaluate(self, packet: MQTTPacket, client_ip: str, client_id: str = "") -> Verdict:
        """Run all applicable rules against *packet*.

        Returns the first REJECT, or ACCEPT if every rule passes.
        """
        if packet.packet_type == PacketType.CONNECT:
            v = self.check_connect_flood(client_ip)
            if v.action == Action.REJECT:
                return v

        if isinstance(packet, PublishPacket):
            v = self.check_publish_flood(client_id or client_ip)
            if v.action == Action.REJECT:
                return v

            v = self.check_payload_size(packet)
            if v.action == Action.REJECT:
                return v

            v = self.check_topic_abuse(packet)
            if v.action == Action.REJECT:
                return v

        return ACCEPT
