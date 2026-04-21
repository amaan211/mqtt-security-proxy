"""Malformed MQTT packet attack — sends structurally invalid packets via
raw sockets to test the proxy's packet validation.

Attacks:
  1. Reserved packet type (type 0)
  2. Invalid remaining-length encoding (5 continuation bytes)
  3. CONNECT with reserved flag bit set in fixed header
  4. CONNECT with reserved bit 0 set in connect flags byte
  5. Truncated CONNECT (body shorter than declared)
  6. Oversized PUBLISH payload (>256 KB)
  7. PUBLISH to wildcard topic (sensors/#)
  8. PUBLISH to excessively deep topic (depth > 10)

Usage:  python malformed.py [target_host] [target_port]
"""

import os
import socket
import struct
import sys
import time

TARGET = os.environ.get("PROXY_HOST", "localhost")
PORT = int(os.environ.get("PROXY_PORT", "1884"))


def mqtt_utf8(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("!H", len(b)) + b


def encode_remaining_length(length: int) -> bytes:
    out = bytearray()
    while True:
        byte = length % 128
        length //= 128
        if length > 0:
            byte |= 0x80
        out.append(byte)
        if length == 0:
            break
    return bytes(out)


def build_connect(client_id: str, username: str = "admin", password: str = "admin") -> bytes:
    var_header = mqtt_utf8("MQTT") + bytes([4, 0xC2]) + struct.pack("!H", 60)
    payload = mqtt_utf8(client_id)
    payload += mqtt_utf8(username)
    pw_bytes = password.encode("utf-8")
    payload += struct.pack("!H", len(pw_bytes)) + pw_bytes
    body = var_header + payload
    return bytes([0x10]) + encode_remaining_length(len(body)) + body


def build_publish(topic: str, payload: bytes) -> bytes:
    body = mqtt_utf8(topic) + payload
    return bytes([0x30]) + encode_remaining_length(len(body)) + body


def send_and_report(name: str, data: bytes, target: str, port: int) -> None:
    """Open a fresh TCP connection, send a valid CONNECT, then the attack
    packet, and report what happened."""
    print(f"  [{name}]")
    print(f"    Sending {len(data)} bytes: {data[:40].hex()}{'...' if len(data) > 40 else ''}")

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect((target, port))

        # Send valid CONNECT first so the proxy has a session
        sock.sendall(build_connect(f"malformed-{name[:8]}"))
        time.sleep(0.2)
        try:
            sock.recv(4)  # consume CONNACK
        except socket.timeout:
            pass

        # Now send the malformed/attack packet
        sock.sendall(data)
        time.sleep(0.3)

        # Try a normal publish after — if it works, proxy kept us alive
        try:
            sock.sendall(build_publish("test/after", b"alive"))
            time.sleep(0.2)
            print(f"    Result: attack packet sent, connection still alive (packet likely dropped)")
        except (BrokenPipeError, ConnectionResetError):
            print(f"    Result: connection closed by proxy")

        sock.close()
    except ConnectionRefusedError:
        print(f"    Result: connection refused")
    except socket.timeout:
        print(f"    Result: connection timed out")
    except Exception as e:
        print(f"    Result: error — {e}")


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else TARGET
    port = int(sys.argv[2]) if len(sys.argv) > 2 else PORT

    print(f"=== Malformed Packet Attack ===")
    print(f"Target: {target}:{port}")
    print()

    # 1. Reserved packet type 0
    print("--- Structural malformations (parser rejects) ---")
    send_and_report(
        "reserved-type-0",
        bytes([0x00, 0x00]),  # packet type 0 is reserved
        target, port,
    )

    # 2. Invalid remaining-length encoding (5 continuation bytes)
    send_and_report(
        "bad-remaining-len",
        bytes([0x10, 0x80, 0x80, 0x80, 0x80, 0x01]),
        target, port,
    )

    # 3. CONNECT with bad fixed-header flags (should be 0)
    valid_connect = build_connect("bad-flags")
    bad_flags = bytearray(valid_connect)
    bad_flags[0] = 0x13  # type=1 (CONNECT) but flags=3 instead of 0
    send_and_report(
        "connect-bad-hdr-flags",
        bytes(bad_flags),
        target, port,
    )

    # 4. CONNECT with reserved bit 0 set in connect flags byte
    bad_cf = bytearray(valid_connect)
    # connect flags byte is at offset: 1(fixed) + rl_bytes + 2+4(proto) + 1(level) = variable
    # For a short client ID the remaining length fits in 1 byte, so offset = 1+1+6+1 = 9
    bad_cf[9] |= 0x01  # set reserved bit
    send_and_report(
        "connect-reserved-bit",
        bytes(bad_cf),
        target, port,
    )

    # 5. Truncated CONNECT — declare 100 bytes remaining but send only 5
    send_and_report(
        "truncated-connect",
        bytes([0x10, 0x64]) + b"\x00" * 5,  # 0x64 = 100, but only 5 bytes follow
        target, port,
    )

    # 6. Oversized PUBLISH payload (>256 KB threshold)
    print()
    print("--- Rule-based violations (rules engine rejects) ---")
    big_payload = b"X" * (256 * 1024 + 100)
    send_and_report(
        "oversized-payload",
        build_publish("test/big", big_payload),
        target, port,
    )

    # 7. PUBLISH to wildcard topic
    send_and_report(
        "wildcard-topic-hash",
        build_publish("sensors/#", b"wildcard"),
        target, port,
    )

    send_and_report(
        "wildcard-topic-plus",
        build_publish("sensors/+/temp", b"wildcard"),
        target, port,
    )

    # 8. Excessively deep topic (depth 15, threshold is 10)
    deep_topic = "/".join(f"level{i}" for i in range(15))
    send_and_report(
        "deep-topic",
        build_publish(deep_topic, b"deep"),
        target, port,
    )

    print()
    print("=== Done ===")
    print("Check proxy logs: docker logs mqtt-proxy")


if __name__ == "__main__":
    main()
