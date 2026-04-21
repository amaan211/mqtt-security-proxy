"""Structured logging for the MQTT security proxy.

Logs to stdout as human-readable lines and optionally to a JSON file.
"""

import json
import logging
import sys
import time


class JSONFormatter(logging.Formatter):
    """Emit each log record as a single JSON line."""

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
            "level": record.levelname,
            "msg": record.getMessage(),
        }
        # Attach any extra fields set via `extra={...}`
        for key in ("client_ip", "client_id", "rule", "reason", "packet_type"):
            val = getattr(record, key, None)
            if val is not None:
                entry[key] = val
        return json.dumps(entry)


def setup_logging(json_path: str | None = None) -> logging.Logger:
    """Configure and return the proxy logger.

    Always logs human-readable lines to stderr.  If *json_path* is given,
    also writes structured JSON lines to that file.
    """
    logger = logging.getLogger("mqtt_proxy")
    logger.setLevel(logging.DEBUG)

    # Console handler — human-readable
    console = logging.StreamHandler(sys.stderr)
    console.setLevel(logging.DEBUG)
    console.setFormatter(logging.Formatter(
        "[%(asctime)s] %(levelname)-5s  %(message)s",
        datefmt="%H:%M:%S",
    ))
    logger.addHandler(console)

    # Optional JSON file handler
    if json_path:
        fh = logging.FileHandler(json_path)
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(JSONFormatter())
        logger.addHandler(fh)

    return logger
