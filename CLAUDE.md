# MQTT Security Proxy — Project Context

## What This Is

A Python-based rate-limiting and anomaly-detection proxy that sits between MQTT clients and a Mosquitto broker. It intercepts, inspects, and filters MQTT traffic at the application layer to mitigate DoS, flooding, and malformed packet attacks.

This is **Part 2** of a university assignment (EE6032/ED5012 at University of Limerick). Part 1 (literature review of 16 IoT security papers) is complete. This implementation must address gaps identified in the literature — specifically the DoS and flooding weaknesses in MQTT documented in our reviewed papers.

## Architecture

```
[MQTT Clients] --> [Python Proxy :1884] --> [Mosquitto Broker :1883]
                        |
                   [Log/Alert Output]
```

The proxy is a **transparent TCP proxy** that:
1. Listens on port 1884 (or configurable)
2. Parses raw MQTT control packet headers (CONNECT, PUBLISH, SUBSCRIBE, PINGREQ, etc.)
3. Applies rate-limiting and anomaly detection rules
4. Forwards clean traffic to Mosquitto on port 1883
5. Drops/logs malicious traffic

## Detection Rules to Implement

| Rule | Description | Threshold (configurable) |
|------|-------------|--------------------------|
| CONNECT flood | Too many CONNECT packets from same IP in time window | e.g. 5 per 10s |
| PUBLISH flood | Rapid-fire PUBLISH to any topic from same client | e.g. 50 per 10s |
| Auth brute-force | Repeated failed CONNECT with bad credentials | e.g. 3 failures per 60s |
| Oversized payload | PUBLISH payload exceeding max size | e.g. >256KB |
| Malformed packets | Invalid MQTT fixed header, bad remaining length encoding, reserved flag abuse | Structural validation |
| Topic abuse | PUBLISH to wildcard topics or excessively deep topic hierarchies | e.g. depth > 10 |

## Tech Stack

- **Language**: Python 3.x with `asyncio`
- **MQTT broker**: Mosquitto (running in Docker or locally)
- **Packet parsing**: Manual parsing of MQTT v3.1.1/v5.0 fixed + variable headers (do NOT depend on paho-mqtt for the proxy itself — parse raw TCP bytes)
- **Attack simulation**: Use `paho-mqtt` Python library to generate attack traffic
- **Containerisation**: Docker Compose with 3 services:
  - `broker` — eclipse-mosquitto:latest
  - `proxy` — custom Python image
  - `attacker` — Python scripts using paho-mqtt
- **Monitoring**: Logs to stdout + optional JSON log file

## Project Structure

```
mqtt-security-proxy/
├── CLAUDE.md              # This file
├── docker-compose.yml     # 3-service setup
├── proxy/
│   ├── Dockerfile
│   ├── main.py            # Entry point — asyncio TCP server
│   ├── mqtt_parser.py     # MQTT packet parser (raw bytes → structured)
│   ├── rules.py           # Detection rules engine
│   ├── rate_limiter.py    # Token bucket / sliding window rate limiter
│   ├── config.py          # Thresholds, ports, configurable params
│   └── logger.py          # Structured logging
├── attacker/
│   ├── Dockerfile
│   ├── flood_connect.py   # CONNECT flood attack script
│   ├── flood_publish.py   # PUBLISH flood attack script
│   ├── malformed.py       # Sends malformed MQTT packets (raw sockets)
│   ├── brute_force.py     # Auth brute-force script
│   └── legit_client.py    # Normal MQTT client for baseline comparison
├── broker/
│   └── mosquitto.conf     # Mosquitto config (listener, auth, logging)
├── tests/
│   ├── test_parser.py     # Unit tests for MQTT parser
│   └── test_rules.py      # Unit tests for detection rules
└── docs/
    └── architecture.md    # Architecture diagram description
```

## MQTT Packet Format Reference

The proxy must parse raw TCP streams. Key MQTT v3.1.1 packet structure:

- **Fixed header**: Byte 1 = packet type (4 bits) + flags (4 bits). Bytes 2+ = remaining length (variable-length encoding, 1-4 bytes).
- **Packet types we care about**: CONNECT (1), CONNACK (2), PUBLISH (3), SUBSCRIBE (8), PINGREQ (12), DISCONNECT (14).
- **CONNECT variable header**: Protocol name ("MQTT"), protocol level (4 for v3.1.1), connect flags, keep alive. Payload has client ID, optional username/password.

## Key Design Decisions

- **No ML** — use simple thresholds and sliding windows. Keeps it lightweight and explainable for the assignment.
- **Transparent proxy** — clients connect to proxy as if it were the broker. No client-side changes needed.
- **asyncio** — non-blocking I/O for handling multiple concurrent client connections.
- **Bidirectional forwarding** — proxy must forward broker responses (CONNACK, SUBACK, PUBACK, etc.) back to clients.
- **Per-IP and per-client-ID tracking** — rate limits keyed on source IP; some rules also track MQTT client ID after CONNECT parsing.

## Evaluation Plan (for the report)

1. **Baseline**: Run Mosquitto with no proxy. Use attack scripts to flood it. Capture metrics (broker CPU, message throughput, response latency).
2. **With proxy**: Same attack traffic through the proxy. Show attacks blocked, legitimate traffic passed.
3. **Latency overhead**: Measure RTT for normal PUBLISH/SUBSCRIBE with and without proxy.
4. **Wireshark captures**: Show blocked vs forwarded packets.
5. **Resource usage**: Proxy memory/CPU footprint during attack.

## Assignment Constraints

- Report is ~15 pages Word doc (Part 1 + Part 2 combined), IEEE or APA references
- 5-minute video demo maximum (lose 1% per minute over)
- Video must cover: novelty, tools/libraries used, algorithms and their purpose
- Must show working implementation with screenshots/logs/captures
- Source code submitted as text with comments (no executables)
- Submission through Brightspace

## Differentiation from Mosquitto Built-ins

Mosquitto has basic `max_connections`, `max_inflight_messages`, and auth plugins. Our proxy is different because:
- It operates at **MQTT application layer** with protocol-aware inspection
- It detects **patterns** (flooding over time windows) not just static limits
- It catches **malformed packets** before they reach the broker
- It provides **per-client behavioural tracking** across sessions
- It's **broker-agnostic** — works in front of any MQTT broker, not just Mosquitto
