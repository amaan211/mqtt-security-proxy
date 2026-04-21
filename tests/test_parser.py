"""Unit tests for mqtt_parser.py."""

import struct
import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "proxy"))

from mqtt_parser import (
    ConnectPacket,
    MQTTPacket,
    MQTTParseError,
    PacketType,
    PublishPacket,
    SubscribePacket,
    decode_remaining_length,
    extract_packets,
    parse_fixed_header,
    parse_packet,
)


# ── Helpers to build raw MQTT bytes ──────────────────────────────────────────

def _encode_remaining_length(length: int) -> bytes:
    """Encode an integer as MQTT variable-length encoding."""
    out = bytearray()
    while True:
        encoded_byte = length % 128
        length //= 128
        if length > 0:
            encoded_byte |= 0x80
        out.append(encoded_byte)
        if length == 0:
            break
    return bytes(out)


def _utf8(s: str) -> bytes:
    """MQTT UTF-8 encoded string (2-byte length prefix + payload)."""
    encoded = s.encode("utf-8")
    return struct.pack("!H", len(encoded)) + encoded


def _build_connect(
    client_id: str = "test-client",
    username: str | None = None,
    password: bytes | None = None,
    keep_alive: int = 60,
    protocol_name: str = "MQTT",
    protocol_level: int = 4,
    will_topic: str | None = None,
    will_message: bytes | None = None,
) -> bytes:
    """Build a raw CONNECT packet."""
    # Variable header
    var_header = _utf8(protocol_name)
    var_header += bytes([protocol_level])

    connect_flags = 0x02  # clean session
    if will_topic is not None:
        connect_flags |= 0x04
    if username is not None:
        connect_flags |= 0x80
    if password is not None:
        connect_flags |= 0x40

    var_header += bytes([connect_flags])
    var_header += struct.pack("!H", keep_alive)

    # Payload
    payload = _utf8(client_id)
    if will_topic is not None:
        payload += _utf8(will_topic)
        wm = will_message or b""
        payload += struct.pack("!H", len(wm)) + wm
    if username is not None:
        payload += _utf8(username)
    if password is not None:
        payload += struct.pack("!H", len(password)) + password

    body = var_header + payload
    fixed = bytes([0x10]) + _encode_remaining_length(len(body))
    return fixed + body


def _build_publish(
    topic: str,
    payload: bytes = b"",
    qos: int = 0,
    retain: bool = False,
    dup: bool = False,
    packet_id: int | None = None,
) -> bytes:
    flags = (qos << 1)
    if retain:
        flags |= 0x01
    if dup:
        flags |= 0x08
    byte1 = 0x30 | flags

    body = _utf8(topic)
    if qos > 0:
        if packet_id is None:
            packet_id = 1
        body += struct.pack("!H", packet_id)
    body += payload

    return bytes([byte1]) + _encode_remaining_length(len(body)) + body


def _build_subscribe(packet_id: int, topics: list[tuple[str, int]]) -> bytes:
    body = struct.pack("!H", packet_id)
    for topic_filter, qos in topics:
        body += _utf8(topic_filter)
        body += bytes([qos])
    fixed = bytes([0x82]) + _encode_remaining_length(len(body))
    return fixed + body


def _build_pingreq() -> bytes:
    return bytes([0xC0, 0x00])


def _build_disconnect() -> bytes:
    return bytes([0xE0, 0x00])


# ── Remaining length encoding / decoding ─────────────────────────────────────

class TestDecodeRemainingLength:
    def test_single_byte(self):
        val, consumed = decode_remaining_length(bytes([0x00]), 0)
        assert val == 0 and consumed == 1

        val, consumed = decode_remaining_length(bytes([0x7F]), 0)
        assert val == 127 and consumed == 1

    def test_two_bytes(self):
        # 128 = 0x00 with continuation + 0x01
        val, consumed = decode_remaining_length(bytes([0x80, 0x01]), 0)
        assert val == 128 and consumed == 2

    def test_max_value(self):
        # 268435455 = 0xFF 0xFF 0xFF 0x7F
        val, consumed = decode_remaining_length(bytes([0xFF, 0xFF, 0xFF, 0x7F]), 0)
        assert val == 268435455 and consumed == 4

    def test_offset(self):
        data = bytes([0x99, 0x80, 0x01])  # junk byte, then 128
        val, consumed = decode_remaining_length(data, 1)
        assert val == 128 and consumed == 2

    def test_incomplete(self):
        with pytest.raises(MQTTParseError, match="Incomplete"):
            decode_remaining_length(bytes([0x80]), 0)

    def test_too_long(self):
        with pytest.raises(MQTTParseError, match="4-byte"):
            decode_remaining_length(bytes([0x80, 0x80, 0x80, 0x80, 0x01]), 0)


# ── Fixed header parsing ─────────────────────────────────────────────────────

class TestParseFixedHeader:
    def test_pingreq(self):
        ptype, flags, rl, hsize = parse_fixed_header(bytes([0xC0, 0x00]))
        assert ptype == 12
        assert flags == 0
        assert rl == 0
        assert hsize == 2

    def test_too_short(self):
        with pytest.raises(MQTTParseError, match="too short"):
            parse_fixed_header(bytes([0xC0]))


# ── CONNECT parsing ──────────────────────────────────────────────────────────

class TestConnectPacket:
    def test_basic_connect(self):
        raw = _build_connect(client_id="my-client", keep_alive=120)
        pkt = parse_packet(raw)
        assert isinstance(pkt, ConnectPacket)
        assert pkt.packet_type == PacketType.CONNECT
        assert pkt.protocol_name == "MQTT"
        assert pkt.protocol_level == 4
        assert pkt.client_id == "my-client"
        assert pkt.keep_alive == 120
        assert pkt.username is None
        assert pkt.password is None

    def test_connect_with_credentials(self):
        raw = _build_connect(
            client_id="auth-client",
            username="admin",
            password=b"secret",
        )
        pkt = parse_packet(raw)
        assert isinstance(pkt, ConnectPacket)
        assert pkt.username == "admin"
        assert pkt.password == b"secret"

    def test_connect_with_will(self):
        raw = _build_connect(
            client_id="will-client",
            will_topic="last/will",
            will_message=b"offline",
        )
        pkt = parse_packet(raw)
        assert isinstance(pkt, ConnectPacket)
        assert pkt.will_topic == "last/will"
        assert pkt.will_message == b"offline"

    def test_connect_bad_reserved_flag(self):
        raw = bytearray(_build_connect())
        # Set reserved bit 0 of connect flags
        # Connect flags byte is at: fixed_header_len + 2(proto name len) +
        # 4("MQTT") + 1(proto level) = header + 7
        _, _, _, hsize = parse_fixed_header(raw)
        raw[hsize + 7] |= 0x01
        with pytest.raises(MQTTParseError, match="reserved flag"):
            parse_packet(bytes(raw))

    def test_connect_bad_packet_flags(self):
        raw = bytearray(_build_connect())
        raw[0] = 0x11  # CONNECT with flags=1 (should be 0)
        with pytest.raises(MQTTParseError, match="reserved flags must be 0"):
            parse_packet(bytes(raw))

    def test_connect_unknown_protocol(self):
        raw = _build_connect(protocol_name="XMQT")
        with pytest.raises(MQTTParseError, match="Unknown protocol"):
            parse_packet(raw)


# ── PUBLISH parsing ──────────────────────────────────────────────────────────

class TestPublishPacket:
    def test_qos0(self):
        raw = _build_publish("sensor/temp", b"22.5")
        pkt = parse_packet(raw)
        assert isinstance(pkt, PublishPacket)
        assert pkt.topic == "sensor/temp"
        assert pkt.publish_payload == b"22.5"
        assert pkt.qos == 0
        assert pkt.retain is False
        assert pkt.dup is False
        assert pkt.packet_id is None

    def test_qos1(self):
        raw = _build_publish("cmd/on", b"1", qos=1, packet_id=42)
        pkt = parse_packet(raw)
        assert isinstance(pkt, PublishPacket)
        assert pkt.qos == 1
        assert pkt.packet_id == 42

    def test_qos2_with_flags(self):
        raw = _build_publish("a/b", b"x", qos=2, retain=True, dup=True, packet_id=99)
        pkt = parse_packet(raw)
        assert pkt.qos == 2
        assert pkt.retain is True
        assert pkt.dup is True
        assert pkt.packet_id == 99

    def test_empty_payload(self):
        raw = _build_publish("test/empty", b"")
        pkt = parse_packet(raw)
        assert pkt.publish_payload == b""

    def test_large_topic(self):
        topic = "a/" * 500 + "end"
        raw = _build_publish(topic, b"data")
        pkt = parse_packet(raw)
        assert pkt.topic == topic


# ── SUBSCRIBE parsing ────────────────────────────────────────────────────────

class TestSubscribePacket:
    def test_single_topic(self):
        raw = _build_subscribe(10, [("home/#", 1)])
        pkt = parse_packet(raw)
        assert isinstance(pkt, SubscribePacket)
        assert pkt.packet_id == 10
        assert pkt.topics == [("home/#", 1)]

    def test_multiple_topics(self):
        topics = [("a/b", 0), ("c/d", 1), ("e/f", 2)]
        raw = _build_subscribe(7, topics)
        pkt = parse_packet(raw)
        assert pkt.topics == topics

    def test_bad_flags(self):
        raw = bytearray(_build_subscribe(1, [("x", 0)]))
        raw[0] = 0x80  # flags = 0 instead of required 0x02
        with pytest.raises(MQTTParseError, match="reserved flags"):
            parse_packet(bytes(raw))

    def test_no_topics(self):
        # Manually build a SUBSCRIBE with packet_id but no topic entries
        body = struct.pack("!H", 1)
        fixed = bytes([0x82]) + _encode_remaining_length(len(body))
        raw = fixed + body
        with pytest.raises(MQTTParseError, match="at least one topic"):
            parse_packet(raw)

    def test_bad_qos(self):
        body = struct.pack("!H", 1) + _utf8("topic") + bytes([3])
        fixed = bytes([0x82]) + _encode_remaining_length(len(body))
        with pytest.raises(MQTTParseError, match="Invalid subscription QoS"):
            parse_packet(fixed + body)


# ── PINGREQ / DISCONNECT ────────────────────────────────────────────────────

class TestPingreqDisconnect:
    def test_pingreq(self):
        pkt = parse_packet(_build_pingreq())
        assert pkt.packet_type == PacketType.PINGREQ
        assert pkt.remaining_length == 0

    def test_disconnect(self):
        pkt = parse_packet(_build_disconnect())
        assert pkt.packet_type == PacketType.DISCONNECT
        assert pkt.remaining_length == 0

    def test_pingreq_bad_flags(self):
        with pytest.raises(MQTTParseError, match="reserved flags"):
            parse_packet(bytes([0xC1, 0x00]))

    def test_pingreq_nonzero_length(self):
        with pytest.raises(MQTTParseError, match="remaining length must be 0"):
            parse_packet(bytes([0xC0, 0x01, 0x00]))

    def test_disconnect_bad_flags(self):
        with pytest.raises(MQTTParseError, match="reserved flags"):
            parse_packet(bytes([0xE1, 0x00]))


# ── extract_packets (stream reassembly) ─────────────────────────────────────

class TestExtractPackets:
    def test_single_packet(self):
        raw = _build_pingreq()
        packets, remaining = extract_packets(raw)
        assert len(packets) == 1
        assert packets[0].packet_type == PacketType.PINGREQ
        assert remaining == b""

    def test_multiple_packets(self):
        raw = _build_pingreq() + _build_disconnect() + _build_publish("t", b"d")
        packets, remaining = extract_packets(raw)
        assert len(packets) == 3
        assert packets[0].packet_type == PacketType.PINGREQ
        assert packets[1].packet_type == PacketType.DISCONNECT
        assert packets[2].packet_type == PacketType.PUBLISH
        assert remaining == b""

    def test_incomplete_packet(self):
        raw = _build_publish("sensor/temp", b"hello")
        # Chop off last 2 bytes
        truncated = raw[:-2]
        packets, remaining = extract_packets(truncated)
        assert len(packets) == 0
        assert remaining == truncated

    def test_complete_plus_partial(self):
        full = _build_pingreq()
        partial = _build_publish("a/b", b"data")[:3]
        packets, remaining = extract_packets(full + partial)
        assert len(packets) == 1
        assert remaining == partial

    def test_empty_input(self):
        packets, remaining = extract_packets(b"")
        assert packets == []
        assert remaining == b""


# ── Malformed packets ────────────────────────────────────────────────────────

class TestMalformed:
    def test_truncated_body(self):
        raw = _build_connect()
        truncated = raw[:5]  # cut off most of the body
        with pytest.raises(MQTTParseError, match="truncated"):
            parse_packet(truncated)

    def test_unknown_packet_type(self):
        # Packet type 0 is reserved
        with pytest.raises(MQTTParseError, match="Unknown packet type"):
            parse_packet(bytes([0x00, 0x00]))

    def test_invalid_remaining_length_encoding(self):
        # 5 continuation bytes
        data = bytes([0x10, 0x80, 0x80, 0x80, 0x80, 0x01])
        with pytest.raises(MQTTParseError):
            parse_packet(data)

    def test_raw_payload_preserved(self):
        raw = _build_connect(client_id="x")
        pkt = parse_packet(raw)
        assert pkt.payload == raw
