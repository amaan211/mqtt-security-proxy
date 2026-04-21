"""MQTT Security Proxy — asyncio TCP server.

Sits between MQTT clients (port 1884) and the Mosquitto broker (port 1883).
Parses every client-to-broker packet, runs detection rules, forwards clean
traffic, and drops + logs anything that violates a rule.  Broker-to-client
traffic is inspected only for CONNACK (to detect auth failures) and then
forwarded transparently.
"""

import asyncio
import os

from config import ProxyConfig
from logger import setup_logging
from mqtt_parser import (
    ConnectPacket,
    MQTTPacket,
    MQTTParseError,
    PacketType,
    extract_packets,
    parse_fixed_header,
    parse_packet,
)
from rules import Action, RulesEngine
from stats import StatsCollector
from stats_api import start_stats_server

BROKER_HOST = os.environ.get("BROKER_HOST", "localhost")
BROKER_PORT = int(os.environ.get("BROKER_PORT", "1883"))
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "1884"))
STATS_API_PORT = int(os.environ.get("STATS_API_PORT", "8081"))
LOG_FILE = os.environ.get("LOG_FILE", "")  # optional JSON log path

log = setup_logging(json_path=LOG_FILE or None)
engine = RulesEngine(ProxyConfig())
stats = StatsCollector()


# ---------------------------------------------------------------------------
# Broker → client relay (with CONNACK inspection)
# ---------------------------------------------------------------------------

async def relay_broker_to_client(
    broker_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    client_ip: str,
    session: dict,
):
    """Forward broker responses to the client.

    Inspects CONNACK packets to detect authentication failures and feed
    them into the rules engine.
    """
    buf = b""
    try:
        while True:
            data = await broker_reader.read(4096)
            if not data:
                break

            buf += data

            # Try to parse packets for CONNACK inspection, but always
            # forward the raw bytes regardless — we never block broker
            # responses.
            parse_offset = 0
            while parse_offset < len(buf):
                remaining = buf[parse_offset:]
                if len(remaining) < 2:
                    break
                try:
                    _, _, rl, hs = parse_fixed_header(remaining)
                except MQTTParseError:
                    break
                total = hs + rl
                if len(remaining) < total:
                    break
                try:
                    pkt = parse_packet(remaining[:total])
                    if pkt.packet_type == PacketType.CONNACK and total >= 4:
                        # CONNACK variable header: byte 0 = flags, byte 1 = return code
                        return_code = remaining[hs + 1]
                        if return_code != 0:
                            log.warning(
                                "Auth failure (CONNACK rc=%d) for %s client_id=%s",
                                return_code, client_ip, session.get("client_id", ""),
                                extra={
                                    "client_ip": client_ip,
                                    "client_id": session.get("client_id", ""),
                                    "packet_type": "CONNACK",
                                    "rule": "auth_failure",
                                    "reason": f"CONNACK return code {return_code}",
                                },
                            )
                            verdict = engine.record_auth_failure(client_ip)
                            if verdict.action == Action.REJECT:
                                log.warning(
                                    "BLOCKED %s | rule=%s | %s",
                                    client_ip, verdict.rule, verdict.reason,
                                    extra={
                                        "client_ip": client_ip,
                                        "rule": verdict.rule,
                                        "reason": verdict.reason,
                                    },
                                )
                                stats.record_blocked(
                                    verdict.rule, client_ip, verdict.reason,
                                )
                                # Close the connection to cut off the brute-forcer
                                client_writer.close()
                                return
                except MQTTParseError:
                    pass
                parse_offset += total

            buf = buf[parse_offset:]

            # Forward everything the broker sent
            client_writer.write(data)
            await client_writer.drain()

    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        pass
    finally:
        try:
            client_writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Client → broker relay (with full packet inspection)
# ---------------------------------------------------------------------------

async def relay_client_to_broker(
    client_reader: asyncio.StreamReader,
    broker_writer: asyncio.StreamWriter,
    client_ip: str,
    session: dict,
):
    """Read client traffic, parse MQTT packets, apply rules, forward clean ones."""
    buf = b""
    try:
        while True:
            data = await client_reader.read(4096)
            if not data:
                break

            buf += data
            forward_bytes = b""

            # Extract as many complete packets as we can
            offset = 0
            while offset < len(buf):
                remaining = buf[offset:]
                if len(remaining) < 2:
                    break

                # Determine packet boundaries
                try:
                    _, _, rl, hs = parse_fixed_header(remaining)
                except MQTTParseError as e:
                    # Malformed fixed header — drop everything in the buffer
                    log.warning(
                        "BLOCKED %s | rule=malformed_packet | %s",
                        client_ip, e,
                        extra={
                            "client_ip": client_ip,
                            "client_id": session.get("client_id", ""),
                            "rule": "malformed_packet",
                            "reason": str(e),
                        },
                    )
                    stats.record_blocked("malformed_packet", client_ip, str(e))
                    buf = b""
                    break

                total = hs + rl
                if len(remaining) < total:
                    break  # incomplete packet, wait for more data

                raw_packet = remaining[:total]
                offset += total

                # Parse the full packet
                try:
                    pkt = parse_packet(raw_packet)
                except MQTTParseError as e:
                    log.warning(
                        "BLOCKED %s | rule=malformed_packet | %s",
                        client_ip, e,
                        extra={
                            "client_ip": client_ip,
                            "client_id": session.get("client_id", ""),
                            "rule": "malformed_packet",
                            "reason": str(e),
                        },
                    )
                    stats.record_blocked("malformed_packet", client_ip, str(e))
                    continue  # drop this packet, try next

                # Track client ID from CONNECT
                if isinstance(pkt, ConnectPacket):
                    session["client_id"] = pkt.client_id
                    log.info(
                        "CONNECT from %s client_id=%s",
                        client_ip, pkt.client_id,
                        extra={
                            "client_ip": client_ip,
                            "client_id": pkt.client_id,
                            "packet_type": "CONNECT",
                        },
                    )

                # Run rules
                verdict = engine.evaluate(
                    pkt,
                    client_ip=client_ip,
                    client_id=session.get("client_id", ""),
                )

                if verdict.action == Action.REJECT:
                    log.warning(
                        "BLOCKED %s | rule=%s | %s",
                        client_ip, verdict.rule, verdict.reason,
                        extra={
                            "client_ip": client_ip,
                            "client_id": session.get("client_id", ""),
                            "packet_type": pkt.packet_type.name,
                            "rule": verdict.rule,
                            "reason": verdict.reason,
                        },
                    )
                    stats.record_blocked(
                        verdict.rule, client_ip, verdict.reason,
                    )
                    continue  # drop this packet

                # Packet accepted — queue its raw bytes for forwarding
                stats.record_forwarded(pkt.packet_type.name)
                forward_bytes += raw_packet

            # Update buffer to only keep unparsed remainder
            buf = buf[offset:]

            # Forward accepted packets to broker
            if forward_bytes:
                broker_writer.write(forward_bytes)
                await broker_writer.drain()

    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        pass
    finally:
        try:
            broker_writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Connection handler
# ---------------------------------------------------------------------------

async def handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
):
    peer = client_writer.get_extra_info("peername")
    client_ip = peer[0] if peer else "unknown"
    log.info("New connection from %s", client_ip, extra={"client_ip": client_ip})

    try:
        broker_reader, broker_writer = await asyncio.open_connection(
            BROKER_HOST, BROKER_PORT,
        )
    except OSError as e:
        log.error(
            "Cannot reach broker %s:%s — %s", BROKER_HOST, BROKER_PORT, e,
        )
        client_writer.close()
        return

    stats.record_connection_opened()

    # Shared mutable state for this connection
    session: dict = {"client_id": ""}

    try:
        await asyncio.gather(
            relay_client_to_broker(client_reader, broker_writer, client_ip, session),
            relay_broker_to_client(broker_reader, client_writer, client_ip, session),
        )
    finally:
        stats.record_connection_closed()
        log.info(
            "Connection closed for %s client_id=%s",
            client_ip, session.get("client_id", ""),
            extra={
                "client_ip": client_ip,
                "client_id": session.get("client_id", ""),
            },
        )
        for w in (broker_writer, client_writer):
            try:
                w.close()
            except Exception:
                pass


async def run():
    server = await asyncio.start_server(handle_client, "0.0.0.0", LISTEN_PORT)
    stats_server = await start_stats_server(stats, host="0.0.0.0", port=STATS_API_PORT)
    addrs = ", ".join(str(s.getsockname()) for s in server.sockets)
    log.info(
        "MQTT Security Proxy listening on %s, forwarding to %s:%s",
        addrs, BROKER_HOST, BROKER_PORT,
    )
    log.info("Stats API listening on 0.0.0.0:%s (GET /stats)", STATS_API_PORT)
    async with server, stats_server:
        await asyncio.gather(
            server.serve_forever(),
            stats_server.serve_forever(),
        )


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        log.info("Shutting down.")
