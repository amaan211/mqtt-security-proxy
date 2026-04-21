"""Minimal asyncio HTTP server that exposes StatsCollector snapshots.

Runs alongside the MQTT proxy on a separate port.  The dashboard polls
`GET /stats` once a second and broadcasts the result to browsers.
Hand-rolled to keep the proxy dependency-free (no aiohttp, no starlette).
"""

import asyncio
import json

from stats import StatsCollector


async def _handle(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    stats: StatsCollector,
) -> None:
    try:
        try:
            raw = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=2.0,
            )
        except (asyncio.IncompleteReadError, asyncio.TimeoutError):
            return

        first_line = raw.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
        parts = first_line.split(" ")
        method = parts[0] if parts else ""
        path = parts[1] if len(parts) > 1 else ""

        if method == "GET" and path.rstrip("/") == "/stats":
            body = json.dumps(stats.get_stats()).encode("utf-8")
            status = b"200 OK"
            ctype = b"application/json"
        elif method == "GET" and path.rstrip("/") == "/health":
            body = b'{"ok":true}'
            status = b"200 OK"
            ctype = b"application/json"
        else:
            body = b"not found\n"
            status = b"404 Not Found"
            ctype = b"text/plain"

        headers = (
            b"HTTP/1.1 " + status + b"\r\n"
            b"Content-Type: " + ctype + b"\r\n"
            b"Access-Control-Allow-Origin: *\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        writer.write(headers + body)
        await writer.drain()
    except (ConnectionResetError, BrokenPipeError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def start_stats_server(
    stats: StatsCollector,
    host: str = "0.0.0.0",
    port: int = 8081,
) -> asyncio.base_events.Server:
    async def _wrapped(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await _handle(r, w, stats)

    return await asyncio.start_server(_wrapped, host, port)
