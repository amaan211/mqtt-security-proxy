"""Real-time stats collector for the MQTT security proxy.

Thread-safe.  Call record_*() from the asyncio proxy handlers on every
packet event; call get_stats() from the dashboard HTTP endpoint.

Tracks:
  - Total counters (lifetime): packets_forwarded, packets_blocked,
    connections_opened, connections_closed, blocks per rule name.
  - Rolling per-second time series (last N seconds) for forwarded and
    blocked counts — used by the dashboard to draw live charts.
  - Recent alert log (last M entries) with timestamp, rule, IP, reason.
  - Active connection count.
"""

import threading
import time
from collections import deque


_DEFAULT_HISTORY = 120  # keep 120 seconds of per-second data
_DEFAULT_ALERTS = 200   # keep last 200 alerts


class StatsCollector:
    """Collects proxy metrics.  One instance per proxy process."""

    def __init__(self, history_seconds: int = _DEFAULT_HISTORY,
                 max_alerts: int = _DEFAULT_ALERTS, clock=None):
        self._lock = threading.Lock()
        self._clock = clock or time.time
        self._history = history_seconds
        self._max_alerts = max_alerts

        # Lifetime totals
        self.packets_forwarded: int = 0
        self.packets_blocked: int = 0
        self.connections_opened: int = 0
        self.connections_closed: int = 0
        self.active_connections: int = 0

        # Per-rule block counters  {rule_name: count}
        self.blocks_by_rule: dict[str, int] = {}

        # Per-packet-type forwarded counters  {type_name: count}
        self.forwarded_by_type: dict[str, int] = {}

        # Rolling per-second time series: deque of (epoch_second, forwarded, blocked)
        self._series: deque[list] = deque()

        # Recent alerts: deque of {ts, rule, client_ip, reason}
        self._alerts: deque[dict] = deque(maxlen=max_alerts)

    # ------------------------------------------------------------------
    # Internal: ensure a bucket exists for the current second
    # ------------------------------------------------------------------

    def _current_bucket(self) -> list:
        """Return [epoch_second, forwarded, blocked] for the current second,
        creating it if needed.  Caller must hold self._lock."""
        now_sec = int(self._clock())
        # Prune old buckets
        cutoff = now_sec - self._history
        while self._series and self._series[0][0] < cutoff:
            self._series.popleft()
        # Get or create current-second bucket
        if self._series and self._series[-1][0] == now_sec:
            return self._series[-1]
        bucket = [now_sec, 0, 0]
        self._series.append(bucket)
        return bucket

    # ------------------------------------------------------------------
    # Recording methods (called from proxy hot path)
    # ------------------------------------------------------------------

    def record_forwarded(self, packet_type: str = "") -> None:
        """Record a packet that passed all rules and was forwarded."""
        with self._lock:
            self.packets_forwarded += 1
            if packet_type:
                self.forwarded_by_type[packet_type] = (
                    self.forwarded_by_type.get(packet_type, 0) + 1
                )
            self._current_bucket()[1] += 1

    def record_blocked(self, rule: str, client_ip: str = "",
                       reason: str = "") -> None:
        """Record a packet that was blocked by a rule."""
        with self._lock:
            self.packets_blocked += 1
            self.blocks_by_rule[rule] = self.blocks_by_rule.get(rule, 0) + 1
            self._current_bucket()[2] += 1
            self._alerts.append({
                "ts": self._clock(),
                "rule": rule,
                "client_ip": client_ip,
                "reason": reason,
            })

    def record_connection_opened(self) -> None:
        with self._lock:
            self.connections_opened += 1
            self.active_connections += 1

    def record_connection_closed(self) -> None:
        with self._lock:
            self.connections_closed += 1
            self.active_connections = max(0, self.active_connections - 1)

    # ------------------------------------------------------------------
    # Query method (called from dashboard endpoint)
    # ------------------------------------------------------------------

    def get_stats(self) -> dict:
        """Return a snapshot of all stats as a JSON-serialisable dict."""
        with self._lock:
            # Prune stale buckets before reading
            now_sec = int(self._clock())
            cutoff = now_sec - self._history
            while self._series and self._series[0][0] < cutoff:
                self._series.popleft()

            return {
                "totals": {
                    "packets_forwarded": self.packets_forwarded,
                    "packets_blocked": self.packets_blocked,
                    "connections_opened": self.connections_opened,
                    "connections_closed": self.connections_closed,
                    "active_connections": self.active_connections,
                },
                "blocks_by_rule": dict(self.blocks_by_rule),
                "forwarded_by_type": dict(self.forwarded_by_type),
                "series": [
                    {"t": b[0], "forwarded": b[1], "blocked": b[2]}
                    for b in self._series
                ],
                "alerts": list(self._alerts),
            }
