"""CONNECT flood attack — opens many rapid TCP connections, each sending a
CONNECT packet.  Default proxy threshold is 5 per 10s, so this should get
blocked after the first 5.

Usage:  python flood_connect.py [count] [target_host] [target_port]
"""

import os
import socket
import struct
import sys
import time

TARGET = os.environ.get("PROXY_HOST", "localhost")
PORT = int(os.environ.get("PROXY_PORT", "1884"))
COUNT = 15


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
    var_header = mqtt_utf8("MQTT")          # protocol name
    var_header += bytes([4])                # protocol level (3.1.1)
    var_header += bytes([0xC2])             # connect flags (clean session + username + password)
    var_header += struct.pack("!H", 60)     # keep alive
    payload = mqtt_utf8(client_id)
    payload += mqtt_utf8(username)
    pw_bytes = password.encode("utf-8")
    payload += struct.pack("!H", len(pw_bytes)) + pw_bytes
    body = var_header + payload
    return bytes([0x10]) + encode_remaining_length(len(body)) + body


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else COUNT
    target = sys.argv[2] if len(sys.argv) > 2 else TARGET
    port = int(sys.argv[3]) if len(sys.argv) > 3 else PORT

    print(f"=== CONNECT Flood Attack ===")
    print(f"Target: {target}:{port}")
    print(f"Sending {count} rapid CONNECT packets")
    print(f"(Proxy threshold: 5 per 10s — expects blocking after #5)")
    print()

    success = 0
    failed = 0

    for i in range(count):
        client_id = f"flood-conn-{i}"
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((target, port))
            sock.sendall(build_connect(client_id))

            # Try to read CONNACK (4 bytes: 0x20 0x02 flags rc)
            try:
                resp = sock.recv(4)
                if len(resp) >= 4 and resp[0] == 0x20:
                    rc = resp[3]
                    if rc == 0:
                        print(f"  [{i:3d}] CONNECT '{client_id}' -> CONNACK OK (accepted)")
                        success += 1
                    else:
                        print(f"  [{i:3d}] CONNECT '{client_id}' -> CONNACK rc={rc} (rejected)")
                        failed += 1
                else:
                    print(f"  [{i:3d}] CONNECT '{client_id}' -> no CONNACK (packet likely dropped)")
                    failed += 1
            except socket.timeout:
                print(f"  [{i:3d}] CONNECT '{client_id}' -> timeout (packet likely dropped)")
                failed += 1

            sock.close()
        except ConnectionRefusedError:
            print(f"  [{i:3d}] CONNECT '{client_id}' -> connection refused")
            failed += 1
        except Exception as e:
            print(f"  [{i:3d}] CONNECT '{client_id}' -> error: {e}")
            failed += 1

        time.sleep(0.05)  # small delay so output is readable

    print()
    print(f"=== Results ===")
    print(f"  Accepted: {success}")
    print(f"  Blocked:  {failed}")
    print(f"  Total:    {count}")


if __name__ == "__main__":
    main()
