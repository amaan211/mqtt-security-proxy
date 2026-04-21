"""MQTT v3.1.1 packet parser — raw TCP bytes to structured packets.

Parses the fixed header, remaining-length encoding, and variable headers
for the packet types the proxy needs to inspect: CONNECT, PUBLISH,
SUBSCRIBE, PINGREQ, DISCONNECT.

Reference: OASIS MQTT v3.1.1 spec, sections 2 and 3.
"""

import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional


class PacketType(IntEnum):
    CONNECT = 1
    CONNACK = 2
    PUBLISH = 3
    PUBACK = 4
    PUBREC = 5
    PUBREL = 6
    PUBCOMP = 7
    SUBSCRIBE = 8
    SUBACK = 9
    UNSUBSCRIBE = 10
    UNSUBACK = 11
    PINGREQ = 12
    PINGRESP = 13
    DISCONNECT = 14


class MQTTParseError(Exception):
    """Raised when a packet is malformed or violates the MQTT spec."""


@dataclass
class MQTTPacket:
    """Base parsed packet with fixed-header fields."""
    packet_type: PacketType
    flags: int
    remaining_length: int
    payload: bytes  # full raw bytes of the packet (fixed header + body)


@dataclass
class ConnectPacket(MQTTPacket):
    protocol_name: str = ""
    protocol_level: int = 0
    connect_flags: int = 0
    keep_alive: int = 0
    client_id: str = ""
    username: Optional[str] = None
    password: Optional[bytes] = None
    will_topic: Optional[str] = None
    will_message: Optional[bytes] = None


@dataclass
class PublishPacket(MQTTPacket):
    topic: str = ""
    packet_id: Optional[int] = None
    qos: int = 0
    retain: bool = False
    dup: bool = False
    publish_payload: bytes = b""


@dataclass
class SubscribePacket(MQTTPacket):
    packet_id: int = 0
    topics: list = field(default_factory=list)  # list of (topic_filter, qos)


# PINGREQ and DISCONNECT have no variable header — MQTTPacket is enough.


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------

def decode_remaining_length(data: bytes, offset: int) -> tuple[int, int]:
    """Decode the MQTT variable-length encoding starting at *offset*.

    Returns (remaining_length, bytes_consumed).
    Raises MQTTParseError on invalid encoding (>4 bytes or premature end).
    """
    multiplier = 1
    value = 0
    index = offset

    for i in range(4):
        if index >= len(data):
            raise MQTTParseError("Incomplete remaining-length encoding")
        encoded_byte = data[index]
        value += (encoded_byte & 0x7F) * multiplier
        index += 1
        if (encoded_byte & 0x80) == 0:
            return value, index - offset
        multiplier *= 128

    raise MQTTParseError("Remaining length exceeds 4-byte encoding limit")


def _decode_utf8_string(data: bytes, offset: int) -> tuple[str, int]:
    """Read an MQTT UTF-8 encoded string (2-byte length prefix).

    Returns (string, total_bytes_consumed).
    """
    if offset + 2 > len(data):
        raise MQTTParseError("Not enough data for UTF-8 string length prefix")
    str_len = struct.unpack("!H", data[offset:offset + 2])[0]
    if offset + 2 + str_len > len(data):
        raise MQTTParseError(
            f"UTF-8 string length {str_len} exceeds available data"
        )
    try:
        s = data[offset + 2:offset + 2 + str_len].decode("utf-8")
    except UnicodeDecodeError as e:
        raise MQTTParseError(f"Invalid UTF-8 in string: {e}") from e
    return s, 2 + str_len


def _decode_uint16(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(data):
        raise MQTTParseError("Not enough data for uint16")
    return struct.unpack("!H", data[offset:offset + 2])[0], 2


# ---------------------------------------------------------------------------
# Packet-type parsers
# ---------------------------------------------------------------------------

def _parse_connect(flags: int, body: bytes, raw: bytes) -> ConnectPacket:
    if flags != 0:
        raise MQTTParseError("CONNECT reserved flags must be 0")

    offset = 0

    # Protocol name
    proto_name, consumed = _decode_utf8_string(body, offset)
    offset += consumed

    if proto_name not in ("MQTT", "MQIsdp"):
        raise MQTTParseError(f"Unknown protocol name: {proto_name}")

    # Protocol level
    if offset >= len(body):
        raise MQTTParseError("Missing protocol level byte")
    proto_level = body[offset]
    offset += 1

    # Connect flags
    if offset >= len(body):
        raise MQTTParseError("Missing connect flags byte")
    connect_flags = body[offset]
    offset += 1

    # Reserved bit (bit 0) must be 0
    if connect_flags & 0x01:
        raise MQTTParseError("CONNECT reserved flag (bit 0) must be 0")

    # Keep alive
    keep_alive, consumed = _decode_uint16(body, offset)
    offset += consumed

    # --- Payload ---
    # Client ID (required)
    client_id, consumed = _decode_utf8_string(body, offset)
    offset += consumed

    will_topic = None
    will_message = None
    username = None
    password = None

    has_will = bool(connect_flags & 0x04)
    has_username = bool(connect_flags & 0x80)
    has_password = bool(connect_flags & 0x40)

    if has_will:
        will_topic, consumed = _decode_utf8_string(body, offset)
        offset += consumed
        # Will message is a 2-byte-length-prefixed blob (not necessarily UTF-8)
        if offset + 2 > len(body):
            raise MQTTParseError("Missing will message length")
        msg_len = struct.unpack("!H", body[offset:offset + 2])[0]
        offset += 2
        if offset + msg_len > len(body):
            raise MQTTParseError("Will message exceeds available data")
        will_message = body[offset:offset + msg_len]
        offset += msg_len

    if has_username:
        username, consumed = _decode_utf8_string(body, offset)
        offset += consumed

    if has_password:
        if offset + 2 > len(body):
            raise MQTTParseError("Missing password length")
        pw_len = struct.unpack("!H", body[offset:offset + 2])[0]
        offset += 2
        if offset + pw_len > len(body):
            raise MQTTParseError("Password exceeds available data")
        password = body[offset:offset + pw_len]
        offset += pw_len

    return ConnectPacket(
        packet_type=PacketType.CONNECT,
        flags=flags,
        remaining_length=len(body),
        payload=raw,
        protocol_name=proto_name,
        protocol_level=proto_level,
        connect_flags=connect_flags,
        keep_alive=keep_alive,
        client_id=client_id,
        username=username,
        password=password,
        will_topic=will_topic,
        will_message=will_message,
    )


def _parse_publish(flags: int, body: bytes, raw: bytes) -> PublishPacket:
    dup = bool(flags & 0x08)
    qos = (flags & 0x06) >> 1
    retain = bool(flags & 0x01)

    if qos > 2:
        raise MQTTParseError(f"Invalid QoS level: {qos}")

    offset = 0

    # Topic name
    topic, consumed = _decode_utf8_string(body, offset)
    offset += consumed

    # Packet identifier (only present for QoS 1 and 2)
    packet_id = None
    if qos > 0:
        packet_id, consumed = _decode_uint16(body, offset)
        offset += consumed

    publish_payload = body[offset:]

    return PublishPacket(
        packet_type=PacketType.PUBLISH,
        flags=flags,
        remaining_length=len(body),
        payload=raw,
        topic=topic,
        packet_id=packet_id,
        qos=qos,
        retain=retain,
        dup=dup,
        publish_payload=publish_payload,
    )


def _parse_subscribe(flags: int, body: bytes, raw: bytes) -> SubscribePacket:
    # SUBSCRIBE fixed-header flags must be 0b0010
    if flags != 0x02:
        raise MQTTParseError(
            f"SUBSCRIBE reserved flags must be 0x02, got 0x{flags:02x}"
        )

    offset = 0

    packet_id, consumed = _decode_uint16(body, offset)
    offset += consumed

    topics = []
    while offset < len(body):
        topic_filter, consumed = _decode_utf8_string(body, offset)
        offset += consumed
        if offset >= len(body):
            raise MQTTParseError("Missing QoS byte for subscription")
        qos = body[offset]
        offset += 1
        if qos > 2:
            raise MQTTParseError(f"Invalid subscription QoS: {qos}")
        topics.append((topic_filter, qos))

    if not topics:
        raise MQTTParseError("SUBSCRIBE must contain at least one topic filter")

    return SubscribePacket(
        packet_type=PacketType.SUBSCRIBE,
        flags=flags,
        remaining_length=len(body),
        payload=raw,
        packet_id=packet_id,
        topics=topics,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def parse_fixed_header(data: bytes) -> tuple[int, int, int, int]:
    """Parse just the fixed header from the start of *data*.

    Returns (packet_type, flags, remaining_length, header_size) where
    header_size is the total bytes consumed by byte-1 + remaining-length.
    Raises MQTTParseError if the data is too short or malformed.
    """
    if len(data) < 2:
        raise MQTTParseError("Data too short for fixed header")

    byte1 = data[0]
    ptype = (byte1 & 0xF0) >> 4
    flags = byte1 & 0x0F

    remaining_length, rl_bytes = decode_remaining_length(data, 1)
    header_size = 1 + rl_bytes
    return ptype, flags, remaining_length, header_size


def parse_packet(data: bytes) -> MQTTPacket:
    """Parse a single complete MQTT packet from *data*.

    *data* must contain exactly one full packet (fixed header + remaining
    bytes).  Use `parse_fixed_header` first to figure out boundaries if
    you're reading from a TCP stream.

    Returns a specialised dataclass for known types, or a generic
    MQTTPacket for types we don't deeply inspect.
    """
    ptype_int, flags, remaining_length, header_size = parse_fixed_header(data)

    total_expected = header_size + remaining_length
    if len(data) < total_expected:
        raise MQTTParseError(
            f"Packet truncated: need {total_expected} bytes, have {len(data)}"
        )

    raw = data[:total_expected]
    body = data[header_size:total_expected]

    try:
        ptype = PacketType(ptype_int)
    except ValueError:
        raise MQTTParseError(f"Unknown packet type: {ptype_int}")

    if ptype == PacketType.CONNECT:
        return _parse_connect(flags, body, raw)
    if ptype == PacketType.PUBLISH:
        return _parse_publish(flags, body, raw)
    if ptype == PacketType.SUBSCRIBE:
        return _parse_subscribe(flags, body, raw)
    if ptype == PacketType.PINGREQ:
        if flags != 0:
            raise MQTTParseError("PINGREQ reserved flags must be 0")
        if remaining_length != 0:
            raise MQTTParseError("PINGREQ remaining length must be 0")
        return MQTTPacket(ptype, flags, remaining_length, raw)
    if ptype == PacketType.DISCONNECT:
        if flags != 0:
            raise MQTTParseError("DISCONNECT reserved flags must be 0")
        if remaining_length != 0:
            raise MQTTParseError("DISCONNECT remaining length must be 0")
        return MQTTPacket(ptype, flags, remaining_length, raw)

    # Other types (CONNACK, PUBACK, etc.) — return generic packet
    return MQTTPacket(ptype, flags, remaining_length, raw)


def extract_packets(data: bytes) -> tuple[list[MQTTPacket], bytes]:
    """Extract as many complete packets as possible from a byte buffer.

    Returns (packets, remaining_bytes) where remaining_bytes is leftover
    data that doesn't form a complete packet yet (for TCP stream reassembly).
    """
    packets = []
    offset = 0

    while offset < len(data):
        # Need at least 2 bytes for fixed header
        if offset + 2 > len(data):
            break

        try:
            _, _, remaining_length, header_size = parse_fixed_header(data[offset:])
        except MQTTParseError:
            break

        total = header_size + remaining_length
        if offset + total > len(data):
            break  # incomplete packet — wait for more data

        pkt = parse_packet(data[offset:offset + total])
        packets.append(pkt)
        offset += total

    return packets, data[offset:]
