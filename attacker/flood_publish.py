"""PUBLISH flood attack — connects once, then sends a burst of PUBLISH
packets as fast as possible.  Default proxy threshold is 50 per 10s.

Usage:  python flood_publish.py [count] [target_host] [target_port]
"""

import os
import socket
import struct
import sys
import time

TARGET = os.environ.get("PROXY_HOST", "localhost")
PORT = int(os.environ.get("PROXY_PORT", "1884"))
COUNT = 80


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


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else COUNT
    target = sys.argv[2] if len(sys.argv) > 2 else TARGET
    port = int(sys.argv[3]) if len(sys.argv) > 3 else PORT

    print(f"=== PUBLISH Flood Attack ===")
    print(f"Target: {target}:{port}")
    print(f"Sending {count} rapid PUBLISH packets on one connection")
    print(f"(Proxy threshold: 50 per 10s — expects blocking after #50)")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect((target, port))

    # Connect first
    sock.sendall(build_connect("flood-publisher"))
    try:
        connack = sock.recv(4)
        if len(connack) >= 4 and connack[0] == 0x20 and connack[3] == 0:
            print("  Connected to broker via proxy")
        else:
            print("  WARNING: unexpected CONNACK response")
    except socket.timeout:
        print("  WARNING: no CONNACK received")

    time.sleep(0.2)

    sent = 0
    for i in range(count):
        msg = f"flood-msg-{i}".encode()
        try:
            sock.sendall(build_publish("flood/topic", msg))
            sent += 1
        except (BrokenPipeError, ConnectionResetError) as e:
            print(f"  [{i:3d}] Connection closed by proxy: {e}")
            break

    print(f"  Sent {sent} PUBLISH packets")
    print()

    # Wait briefly, then check if connection is still alive
    time.sleep(0.5)
    try:
        # Send one more to test
        sock.sendall(build_publish("flood/topic", b"final"))
        print("  Connection still open after flood (dropped packets silently)")
    except (BrokenPipeError, ConnectionResetError):
        print("  Connection was closed by proxy after flood")

    sock.close()

    print()
    print(f"=== Results ===")
    print(f"  Sent: {sent} PUBLISH packets")
    print(f"  First ~50 should have been forwarded, rest dropped by proxy")
    print(f"  Check proxy logs: docker logs mqtt-proxy")


if __name__ == "__main__":
    main()
