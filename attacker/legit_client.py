"""Legitimate MQTT client for baseline comparison.

Connects through the proxy, subscribes, publishes a few messages at
normal pace, receives them back, and disconnects cleanly.  This should
never trigger any detection rules.

Usage:  python legit_client.py [target_host] [target_port]
"""

import os
import sys
import time
import threading
import paho.mqtt.client as mqtt

TARGET = os.environ.get("PROXY_HOST", "localhost")
PORT = int(os.environ.get("PROXY_PORT", "1884"))
NUM_MESSAGES = 10

received = []
connected_event = threading.Event()


def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code == 0:
        print(f"  Connected successfully (clean session)")
        client.subscribe("test/legit", qos=1)
        print(f"  Subscribed to test/legit (QoS 1)")
        connected_event.set()
    else:
        print(f"  Connection failed: {reason_code}")


def on_message(client, userdata, msg):
    payload = msg.payload.decode("utf-8", errors="replace")
    received.append(payload)
    print(f"  <- Received: [{msg.topic}] {payload}")


def on_disconnect(client, userdata, flags, reason_code, properties):
    print(f"  Disconnected (rc={reason_code})")


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else TARGET
    port = int(sys.argv[2]) if len(sys.argv) > 2 else PORT

    print(f"=== Legitimate MQTT Client ===")
    print(f"Target: {target}:{port}")
    print(f"Publishing {NUM_MESSAGES} messages at 1/s to test/legit")
    print()

    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id="legit-baseline-client",
    )
    client.username_pw_set("admin", "admin")
    client.on_connect = on_connect
    client.on_message = on_message
    client.on_disconnect = on_disconnect

    print(f"  Connecting to {target}:{port} ...")
    client.connect(target, port, keepalive=60)
    client.loop_start()

    # Wait for connection
    if not connected_event.wait(timeout=5):
        print("  ERROR: connection timed out")
        client.loop_stop()
        sys.exit(1)

    time.sleep(0.5)

    # Publish at a normal rate
    print()
    for i in range(NUM_MESSAGES):
        payload = f"message-{i:03d}"
        client.publish("test/legit", payload, qos=1)
        print(f"  -> Published: [{i+1}/{NUM_MESSAGES}] {payload}")
        time.sleep(1)

    # Give time for last messages to arrive
    time.sleep(2)

    client.disconnect()
    client.loop_stop()

    print()
    print(f"=== Results ===")
    print(f"  Published:  {NUM_MESSAGES}")
    print(f"  Received:   {len(received)}")
    if len(received) == NUM_MESSAGES:
        print(f"  Status:     ALL messages delivered successfully")
    else:
        print(f"  Status:     {NUM_MESSAGES - len(received)} message(s) missing")


if __name__ == "__main__":
    main()
