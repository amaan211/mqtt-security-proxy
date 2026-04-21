"""MQTT Proxy live dashboard — Flask + Flask-SocketIO.

Polls the proxy's stats HTTP API (default http://proxy:8081/stats) on a
fixed interval and broadcasts the JSON payload to every connected
browser over Socket.IO.  All rendering happens client-side in
templates/index.html.
"""

import json
import os
from urllib.error import URLError
from urllib.request import urlopen

from flask import Flask, render_template
from flask_socketio import SocketIO

PROXY_STATS_URL = os.environ.get("PROXY_STATS_URL", "http://proxy:8081/stats")
POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL", "1.0"))
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8080"))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-dashboard-secret")

socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")


@app.route("/")
def index():
    return render_template("index.html")


def _fetch_stats():
    """Fetch one snapshot from the proxy stats endpoint (or return None)."""
    try:
        with urlopen(PROXY_STATS_URL, timeout=2) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (URLError, TimeoutError, ConnectionError, json.JSONDecodeError, OSError):
        return None


def poll_stats_loop():
    """Background loop: broadcast the proxy's stats snapshot every tick."""
    while True:
        data = _fetch_stats()
        if data is not None:
            socketio.emit("stats", data)
        socketio.sleep(POLL_INTERVAL)


@socketio.on("connect")
def on_connect():
    # Push one snapshot immediately so a fresh client isn't blank.
    data = _fetch_stats()
    if data is not None:
        socketio.emit("stats", data)


if __name__ == "__main__":
    socketio.start_background_task(poll_stats_loop)
    socketio.run(
        app,
        host="0.0.0.0",
        port=LISTEN_PORT,
        allow_unsafe_werkzeug=True,
    )
