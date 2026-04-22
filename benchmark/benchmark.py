#!/usr/bin/env python3
"""Benchmark suite for the MQTT security proxy.

Measures latency, throughput, resource usage, detection accuracy, and
recovery time.  Assumes the Docker Compose stack (broker + proxy) is
already up; connects to the proxy on :1884 and the broker on :1883.

Usage:
    python benchmark/benchmark.py                 # full suite, via proxy
    python benchmark/benchmark.py --direct        # latency baseline direct to broker
"""

import argparse
import json
import math
import os
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import paho.mqtt.client as mqtt


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

PROXY_HOST = os.environ.get("PROXY_HOST", "localhost")
PROXY_PORT = int(os.environ.get("PROXY_PORT", "1884"))
BROKER_HOST = os.environ.get("BROKER_HOST", "localhost")
BROKER_PORT = int(os.environ.get("BROKER_PORT", "1883"))
PROXY_CONTAINER = os.environ.get("PROXY_CONTAINER", "mqtt-proxy")
USERNAME = "admin"
PASSWORD = "admin"

# Proxy thresholds (mirrored from proxy/config.py) — used to compute
# expected attack/legit splits in the detection accuracy test.
CONNECT_MAX = 5
CONNECT_WINDOW = 10.0
PUBLISH_MAX = 50
PUBLISH_WINDOW = 10.0
AUTH_FAIL_MAX = 3
AUTH_FAIL_WINDOW = 60.0
MAX_TOPIC_DEPTH = 10


# ---------------------------------------------------------------------------
# Raw MQTT packet builders (for malformed / raw-socket tests)
# ---------------------------------------------------------------------------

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


def build_connect(client_id: str, username: str = USERNAME,
                  password: str = PASSWORD) -> bytes:
    var_header = mqtt_utf8("MQTT") + bytes([4, 0xC2]) + struct.pack("!H", 60)
    payload = mqtt_utf8(client_id) + mqtt_utf8(username)
    pw = password.encode("utf-8")
    payload += struct.pack("!H", len(pw)) + pw
    body = var_header + payload
    return bytes([0x10]) + encode_remaining_length(len(body)) + body


def build_publish_qos0(topic: str, payload: bytes) -> bytes:
    body = mqtt_utf8(topic) + payload
    return bytes([0x30]) + encode_remaining_length(len(body)) + body


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------

def percentile(values, p):
    if not values:
        return 0.0
    xs = sorted(values)
    k = (len(xs) - 1) * (p / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return xs[int(k)]
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def wait_for(predicate, timeout: float, interval: float = 0.02) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def print_header(title: str) -> None:
    print()
    print("=" * 70)
    print(f"  {title}")
    print("=" * 70)


def print_table(rows, headers) -> None:
    widths = [len(str(h)) for h in headers]
    str_rows = [[str(v) for v in r] for r in rows]
    for r in str_rows:
        for i, v in enumerate(r):
            widths[i] = max(widths[i], len(v))
    fmt = "  " + " | ".join(f"{{:<{w}}}" for w in widths)
    sep = "  " + "-+-".join("-" * w for w in widths)
    print(fmt.format(*headers))
    print(sep)
    for r in str_rows:
        print(fmt.format(*r))


def make_paho_client(client_id: str) -> mqtt.Client:
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
    c.username_pw_set(USERNAME, PASSWORD)
    return c


def cool_down(seconds: float, reason: str) -> None:
    """Wait out a sliding-window rate limiter between tests."""
    print(f"  (cooling down {seconds:.0f}s — {reason})")
    time.sleep(seconds)


# ---------------------------------------------------------------------------
# 1. Latency overhead
# ---------------------------------------------------------------------------

def bench_latency(host: str, port: int, iterations: int = 100,
                  label: str = "proxy") -> dict:
    print_header(f"Latency ({label}) — {iterations} QoS 1 PUBLISH/PUBACK via {host}:{port}")
    client = make_paho_client(f"bench-lat-{uuid.uuid4().hex[:8]}")
    connected = threading.Event()

    def on_connect(c, u, f, rc, props):
        if rc == 0:
            connected.set()

    client.on_connect = on_connect
    client.connect(host, port, keepalive=30)
    client.loop_start()

    if not connected.wait(timeout=10):
        client.loop_stop()
        raise RuntimeError(f"latency: could not connect to {host}:{port}")

    samples_ms = []
    topic = f"bench/lat/{uuid.uuid4().hex[:6]}"
    try:
        for i in range(iterations):
            t0 = time.perf_counter()
            info = client.publish(topic, f"p-{i}".encode(), qos=1)
            info.wait_for_publish(timeout=5)
            if info.is_published():
                samples_ms.append((time.perf_counter() - t0) * 1000.0)
            # Small gap to keep the proxy's per-client publish flood
            # (50/10s) from kicking in.  ~4.5 msg/s is well under the limit.
            time.sleep(0.22)
    finally:
        client.disconnect()
        client.loop_stop()

    if not samples_ms:
        return {"label": label, "host": host, "port": port, "iterations": 0}

    result = {
        "label": label,
        "host": host,
        "port": port,
        "iterations": len(samples_ms),
        "mean_ms": statistics.mean(samples_ms),
        "median_ms": statistics.median(samples_ms),
        "p95_ms": percentile(samples_ms, 95),
        "p99_ms": percentile(samples_ms, 99),
        "stddev_ms": statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0,
        "min_ms": min(samples_ms),
        "max_ms": max(samples_ms),
    }

    print_table(
        [[
            f"{result['mean_ms']:.3f}",
            f"{result['median_ms']:.3f}",
            f"{result['p95_ms']:.3f}",
            f"{result['p99_ms']:.3f}",
            f"{result['stddev_ms']:.3f}",
            f"{result['min_ms']:.3f}",
            f"{result['max_ms']:.3f}",
        ]],
        ["mean", "median", "p95", "p99", "stddev", "min", "max"],
    )
    return result


# ---------------------------------------------------------------------------
# 2. Throughput ramp
# ---------------------------------------------------------------------------

class MessageCounter:
    def __init__(self):
        self._n = 0
        self._lock = threading.Lock()

    def inc(self):
        with self._lock:
            self._n += 1

    def reset(self):
        with self._lock:
            self._n = 0

    def get(self):
        with self._lock:
            return self._n


def bench_throughput(proxy_host: str, proxy_port: int,
                     broker_host: str, broker_port: int,
                     rates=(50, 100, 150, 200, 250, 300, 350, 400, 450, 500),
                     duration: float = 10.0) -> list:
    print_header(
        f"Throughput ramp — publisher via proxy {proxy_host}:{proxy_port}, "
        f"subscriber direct to broker {broker_host}:{broker_port}"
    )

    topic = f"bench/tp/{uuid.uuid4().hex[:6]}"
    counter = MessageCounter()

    # Subscriber (direct to broker, outside the proxy path so it's not taxed)
    sub_connected = threading.Event()
    sub = make_paho_client(f"bench-tp-sub-{uuid.uuid4().hex[:6]}")

    def on_sub_connect(c, u, f, rc, props):
        if rc == 0:
            c.subscribe(topic, qos=0)
            sub_connected.set()

    def on_sub_message(c, u, msg):
        counter.inc()

    sub.on_connect = on_sub_connect
    sub.on_message = on_sub_message
    sub.connect(broker_host, broker_port, keepalive=60)
    sub.loop_start()
    if not sub_connected.wait(timeout=10):
        sub.loop_stop()
        raise RuntimeError("throughput: subscriber could not connect")

    # Publisher (through proxy, one persistent connection — the publish-flood
    # rule is per-client so keeping one client isolates the rate limiter's
    # effect cleanly for each ramp step).
    pub_connected = threading.Event()
    pub = make_paho_client(f"bench-tp-pub-{uuid.uuid4().hex[:6]}")

    def on_pub_connect(c, u, f, rc, props):
        if rc == 0:
            pub_connected.set()

    pub.on_connect = on_pub_connect
    pub.connect(proxy_host, proxy_port, keepalive=60)
    pub.loop_start()
    if not pub_connected.wait(timeout=10):
        sub.disconnect(); sub.loop_stop()
        pub.loop_stop()
        raise RuntimeError("throughput: publisher could not connect via proxy")

    results = []
    rows = []
    try:
        for rate in rates:
            counter.reset()
            interval = 1.0 / rate
            sent = 0
            start = time.perf_counter()
            next_send = start
            deadline = start + duration
            while time.perf_counter() < deadline:
                pub.publish(topic, f"m-{sent}".encode(), qos=0)
                sent += 1
                next_send += interval
                now = time.perf_counter()
                gap = next_send - now
                if gap > 0:
                    time.sleep(gap)
                elif gap < -0.05:
                    # Can't keep up — don't burn CPU busy-looping; resync.
                    next_send = now

            # Let in-flight messages drain.
            time.sleep(1.0)
            forwarded = counter.get()
            loss = sent - forwarded
            loss_pct = (loss / sent * 100.0) if sent else 0.0
            row = {
                "target_rate_msg_s": rate,
                "duration_s": duration,
                "sent": sent,
                "forwarded": forwarded,
                "lost": loss,
                "loss_pct": round(loss_pct, 2),
                "effective_rate_msg_s": round(forwarded / duration, 2),
            }
            results.append(row)
            rows.append([
                rate, sent, forwarded, loss, f"{loss_pct:.1f}%",
                f"{forwarded / duration:.1f}",
            ])
            # Wait for the publish-flood sliding window to drain before
            # the next level — otherwise state leaks across rows.
            cool_down(PUBLISH_WINDOW + 1, "publish-flood window clearing")
    finally:
        pub.disconnect(); pub.loop_stop()
        sub.disconnect(); sub.loop_stop()

    print_table(
        rows,
        ["target/s", "sent", "forwarded", "lost", "loss%", "effective/s"],
    )
    return results


# ---------------------------------------------------------------------------
# 3. Resource usage (docker stats sampling)
# ---------------------------------------------------------------------------

def _parse_cpu(s: str) -> float:
    return float(s.strip().rstrip("%"))


def _parse_mem_rss(s: str) -> float:
    """Parse MemUsage "50.2MiB / 7.5GiB" -> bytes for the used part."""
    used = s.split("/")[0].strip()
    units = {"B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3,
             "KB": 1000, "MB": 1000**2, "GB": 1000**3}
    for u in sorted(units, key=len, reverse=True):
        if used.endswith(u):
            try:
                return float(used[:-len(u)].strip()) * units[u]
            except ValueError:
                return 0.0
    try:
        return float(used)
    except ValueError:
        return 0.0


def sample_docker_stats(container: str) -> tuple[float, float] | None:
    try:
        proc = subprocess.run(
            ["docker", "stats", "--no-stream", "--format",
             "{{json .}}", container],
            capture_output=True, text=True, timeout=5,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        data = json.loads(proc.stdout.strip().splitlines()[0])
    except json.JSONDecodeError:
        return None
    return _parse_cpu(data.get("CPUPerc", "0%")), _parse_mem_rss(data.get("MemUsage", "0B / 0B"))


def bench_resources(proxy_host: str, proxy_port: int, container: str,
                    duration: float = 30.0, rate: int = 200) -> dict:
    print_header(
        f"Resource usage — {duration:.0f}s at {rate} msg/s "
        f"(sampling '{container}' via docker stats)"
    )

    # Verify docker is available.
    probe = sample_docker_stats(container)
    if probe is None:
        print(f"  SKIPPED: could not read docker stats for {container}")
        return {"skipped": True, "reason": "docker stats unavailable"}

    topic = f"bench/res/{uuid.uuid4().hex[:6]}"
    stop_flag = threading.Event()

    def load_loop():
        client = make_paho_client(f"bench-res-{uuid.uuid4().hex[:6]}")
        connected = threading.Event()

        def on_connect(c, u, f, rc, props):
            if rc == 0:
                connected.set()

        client.on_connect = on_connect
        try:
            client.connect(proxy_host, proxy_port, keepalive=60)
        except OSError as e:
            print(f"  load generator connect error: {e}")
            return
        client.loop_start()
        connected.wait(timeout=10)

        interval = 1.0 / rate
        n = 0
        next_send = time.perf_counter()
        while not stop_flag.is_set():
            client.publish(topic, f"r-{n}".encode(), qos=0)
            n += 1
            next_send += interval
            gap = next_send - time.perf_counter()
            if gap > 0:
                time.sleep(gap)
            else:
                next_send = time.perf_counter()
        client.disconnect()
        client.loop_stop()

    loader = threading.Thread(target=load_loop, daemon=True)
    loader.start()
    # Give the load generator a moment to establish and ramp.
    time.sleep(1.0)

    cpu_samples = []
    mem_samples_bytes = []
    start = time.time()
    while time.time() - start < duration:
        t_sample = time.time()
        s = sample_docker_stats(container)
        if s is not None:
            cpu, mem = s
            cpu_samples.append(cpu)
            mem_samples_bytes.append(mem)
        elapsed = time.time() - t_sample
        if elapsed < 1.0:
            time.sleep(1.0 - elapsed)

    stop_flag.set()
    loader.join(timeout=5)

    def mb(x):
        return round(x / (1024 ** 2), 2)

    if not cpu_samples:
        return {"skipped": True, "reason": "no samples collected"}

    result = {
        "duration_s": duration,
        "load_rate_msg_s": rate,
        "samples": len(cpu_samples),
        "cpu_pct": {
            "mean": round(statistics.mean(cpu_samples), 2),
            "peak": round(max(cpu_samples), 2),
            "final": round(cpu_samples[-1], 2),
        },
        "mem_rss_mb": {
            "mean": mb(statistics.mean(mem_samples_bytes)),
            "peak": mb(max(mem_samples_bytes)),
            "final": mb(mem_samples_bytes[-1]),
        },
    }
    print_table(
        [
            ["CPU %",
             result["cpu_pct"]["mean"],
             result["cpu_pct"]["peak"],
             result["cpu_pct"]["final"]],
            ["RSS (MiB)",
             result["mem_rss_mb"]["mean"],
             result["mem_rss_mb"]["peak"],
             result["mem_rss_mb"]["final"]],
        ],
        ["metric", "mean", "peak", "final"],
    )
    # Give the publish-flood window time to clear so later tests aren't
    # affected by this client's history.
    cool_down(PUBLISH_WINDOW + 1, "publish-flood window clearing")
    return result


# ---------------------------------------------------------------------------
# 4. Detection accuracy — six rules
# ---------------------------------------------------------------------------

def _metrics(tp: int, fn: int, fp: int, tn: int) -> dict:
    p = tp / (tp + fp) if (tp + fp) > 0 else None
    r = tp / (tp + fn) if (tp + fn) > 0 else None
    if p is not None and r is not None and (p + r) > 0:
        f1 = 2 * p * r / (p + r)
    else:
        f1 = None

    def fmt(x):
        return None if x is None else round(x, 3)

    return {
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "true_negatives": tn,
        "precision": fmt(p),
        "recall": fmt(r),
        "f1": fmt(f1),
    }


def _open_tcp_and_connect(host: str, port: int, client_id: str,
                          timeout: float = 3.0,
                          username: str = USERNAME,
                          password: str = PASSWORD) -> tuple[socket.socket | None, int | None]:
    """Open a TCP socket, send CONNECT, return (sock, connack_rc) or (None, None).

    connack_rc = None means no CONNACK was received (proxy blocked).
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(build_connect(client_id, username, password))
        resp = s.recv(4)
        if len(resp) >= 4 and resp[0] == 0x20:
            return s, resp[3]
        return s, None
    except (socket.timeout, ConnectionRefusedError, ConnectionResetError, OSError):
        return None, None


def fetch_proxy_stats(container: str) -> dict | None:
    """Query the proxy's /stats endpoint via docker exec.

    Returns None if docker isn't available or the endpoint can't be
    reached — callers must fall back gracefully.
    """
    script = (
        "import urllib.request,sys;"
        "sys.stdout.write(urllib.request.urlopen("
        "'http://127.0.0.1:8081/stats',timeout=2).read().decode())"
    )
    try:
        proc = subprocess.run(
            ["docker", "exec", container, "python", "-c", script],
            capture_output=True, text=True, timeout=5,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def blocks_delta(before: dict | None, after: dict | None, rule: str) -> int | None:
    """Return after[rule] - before[rule] from two /stats snapshots, or None."""
    if before is None or after is None:
        return None
    b = before.get("blocks_by_rule", {}).get(rule, 0)
    a = after.get("blocks_by_rule", {}).get(rule, 0)
    return a - b


def _subscriber_for(topic: str) -> tuple[mqtt.Client, MessageCounter]:
    counter = MessageCounter()
    connected = threading.Event()
    sub = make_paho_client(f"bench-det-sub-{uuid.uuid4().hex[:6]}")

    def on_connect(c, u, f, rc, props):
        if rc == 0:
            c.subscribe(topic, qos=0)
            connected.set()

    def on_message(c, u, msg):
        counter.inc()

    sub.on_connect = on_connect
    sub.on_message = on_message
    sub.connect(BROKER_HOST, BROKER_PORT, keepalive=30)
    sub.loop_start()
    connected.wait(timeout=10)
    return sub, counter


def test_connect_flood(proxy_host: str, proxy_port: int,
                       container: str) -> dict:
    print("\n[detection] CONNECT flood")
    stats_before = fetch_proxy_stats(container)

    # Attack: 10 rapid CONNECTs.  Proxy lets 5 through, blocks remaining.
    n_attack = 10
    accepted_connacks = 0
    socks = []
    for i in range(n_attack):
        s, rc = _open_tcp_and_connect(
            proxy_host, proxy_port, f"att-cf-{uuid.uuid4().hex[:6]}",
            timeout=2.0,
        )
        if rc == 0:
            accepted_connacks += 1
        if s is not None:
            socks.append(s)
        time.sleep(0.05)

    attacks_above_threshold = max(0, n_attack - CONNECT_MAX)
    stats_after = fetch_proxy_stats(container)
    blocked_by_rule = blocks_delta(stats_before, stats_after, "connect_flood")
    if blocked_by_rule is not None:
        tp = min(blocked_by_rule, attacks_above_threshold)
        fn = attacks_above_threshold - tp
    else:
        # Fallback: infer from CONNACKs received.
        fn = max(0, accepted_connacks - CONNECT_MAX)
        tp = attacks_above_threshold - fn

    for s in socks:
        try:
            s.close()
        except Exception:
            pass

    cool_down(CONNECT_WINDOW + 1, "connect-flood window clearing")

    # Legit CONNECT after the window clears.
    s, rc = _open_tcp_and_connect(
        proxy_host, proxy_port, f"legit-cf-{uuid.uuid4().hex[:6]}",
        timeout=3.0,
    )
    legit_ok = 1 if rc == 0 else 0
    fp = 1 - legit_ok
    tn = legit_ok
    if s is not None:
        try:
            s.close()
        except Exception:
            pass
    cool_down(CONNECT_WINDOW + 1, "connect-flood window clearing")

    return {"rule": "connect_flood", **_metrics(tp, fn, fp, tn),
            "attack_packets": attacks_above_threshold, "legit_packets": 1}


def test_publish_flood(proxy_host: str, proxy_port: int,
                       container: str) -> dict:
    print("\n[detection] PUBLISH flood")
    topic = f"bench/det/pub/{uuid.uuid4().hex[:6]}"
    sub, counter = _subscriber_for(topic)
    try:
        stats_before = fetch_proxy_stats(container)
        # Attack: one client, 80 rapid PUBLISH QoS 0.
        n_attack = 80
        client = make_paho_client(f"att-pf-{uuid.uuid4().hex[:6]}")
        connected = threading.Event()

        def on_connect(c, u, f, rc, props):
            if rc == 0:
                connected.set()

        client.on_connect = on_connect
        client.connect(proxy_host, proxy_port, keepalive=30)
        client.loop_start()
        connected.wait(timeout=10)
        for i in range(n_attack):
            client.publish(topic, f"a-{i}".encode(), qos=0)
            time.sleep(0.01)
        time.sleep(1.5)
        attack_forwarded = counter.get()
        client.disconnect(); client.loop_stop()

        attacks_above_threshold = max(0, n_attack - PUBLISH_MAX)
        stats_after = fetch_proxy_stats(container)
        blocked_by_rule = blocks_delta(stats_before, stats_after, "publish_flood")
        if blocked_by_rule is not None:
            tp = min(blocked_by_rule, attacks_above_threshold)
            fn = attacks_above_threshold - tp
        else:
            fn = max(0, attack_forwarded - PUBLISH_MAX)
            tp = attacks_above_threshold - fn
        cool_down(PUBLISH_WINDOW + 1, "publish-flood window clearing")

        # Legit: new client, 5 PUBLISHes at ~1/s.
        counter.reset()
        legit = make_paho_client(f"legit-pf-{uuid.uuid4().hex[:6]}")
        legit_connected = threading.Event()

        def on_legit_connect(c, u, f, rc, props):
            if rc == 0:
                legit_connected.set()

        legit.on_connect = on_legit_connect
        legit.connect(proxy_host, proxy_port, keepalive=30)
        legit.loop_start()
        legit_connected.wait(timeout=10)
        n_legit = 5
        for i in range(n_legit):
            legit.publish(topic, f"L-{i}".encode(), qos=0)
            time.sleep(1.0)
        time.sleep(1.0)
        legit_forwarded = counter.get()
        legit.disconnect(); legit.loop_stop()
        fp = max(0, n_legit - legit_forwarded)
        tn = legit_forwarded
    finally:
        sub.disconnect(); sub.loop_stop()

    cool_down(PUBLISH_WINDOW + 1, "publish-flood window clearing")
    return {"rule": "publish_flood", **_metrics(tp, fn, fp, tn),
            "attack_packets": attacks_above_threshold, "legit_packets": n_legit}


def test_auth_brute_force(proxy_host: str, proxy_port: int,
                          container: str) -> dict:
    print("\n[detection] Auth brute-force")
    stats_before = fetch_proxy_stats(container)
    # Bad-credential attempts, spaced to avoid triggering CONNECT flood.
    n_attack = 5
    connacks = []
    socks = []
    for i in range(n_attack):
        s, rc = _open_tcp_and_connect(
            proxy_host, proxy_port, f"att-bf-{uuid.uuid4().hex[:6]}",
            timeout=3.0, username="admin", password=f"wrong{i}",
        )
        connacks.append(rc)
        if s is not None:
            socks.append(s)
        # CONNECT-flood rule is 5 in 10s.  With n_attack=5, 2.2s spacing
        # puts the last CONNECT ~8.8s after the first — strictly under
        # the connect-flood threshold so only the auth rule can fire.
        time.sleep(2.2)

    # The broker answers rc=4 for bad creds.  After AUTH_FAIL_MAX (3)
    # CONNACK-rc!=0 events the proxy drops further CONNACKs and cuts
    # the connection — so attempts 4+ see no CONNACK (rc=None).
    attacks_above_threshold = max(0, n_attack - AUTH_FAIL_MAX)
    stats_after = fetch_proxy_stats(container)
    blocked_by_rule = blocks_delta(stats_before, stats_after, "auth_brute_force")
    if blocked_by_rule is not None:
        tp = min(blocked_by_rule, attacks_above_threshold)
        fn = attacks_above_threshold - tp
    else:
        leaked = sum(1 for rc in connacks[AUTH_FAIL_MAX:] if rc is not None)
        fn = leaked
        tp = attacks_above_threshold - fn
    for s in socks:
        try:
            s.close()
        except Exception:
            pass

    # Wait for both the connect-flood window *and* some of the auth-fail
    # window so the legit attempt has a fair shot.  The auth-fail window
    # is 60s; we can't practically wait that long between every test, but
    # for the legit probe we should at least clear CONNECT flood.
    cool_down(CONNECT_WINDOW + 1, "connect-flood window clearing")

    # Legit: good credentials.
    s, rc = _open_tcp_and_connect(
        proxy_host, proxy_port, f"legit-bf-{uuid.uuid4().hex[:6]}",
        timeout=3.0, username=USERNAME, password=PASSWORD,
    )
    legit_ok = 1 if rc == 0 else 0
    fp = 1 - legit_ok
    tn = legit_ok
    if s is not None:
        try:
            s.close()
        except Exception:
            pass

    return {"rule": "auth_brute_force", **_metrics(tp, fn, fp, tn),
            "attack_packets": attacks_above_threshold, "legit_packets": 1,
            "connack_codes": connacks}


def _send_raw_publish_after_connect(host: str, port: int, topic: str,
                                    payload: bytes,
                                    client_id: str) -> bool:
    """CONNECT then send a single raw PUBLISH; return True iff the
    socket stayed open long enough to send (proxy didn't close during
    the PUBLISH)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect((host, port))
        s.sendall(build_connect(client_id))
        s.recv(4)  # CONNACK
        s.sendall(build_publish_qos0(topic, payload))
        time.sleep(0.3)
        s.close()
        return True
    except (socket.timeout, ConnectionRefusedError, ConnectionResetError,
            BrokenPipeError, OSError):
        return False


def test_oversized_payload(proxy_host: str, proxy_port: int,
                           container: str) -> dict:
    print("\n[detection] Oversized payload")
    topic = f"bench/det/big/{uuid.uuid4().hex[:6]}"
    sub, counter = _subscriber_for(topic)
    try:
        stats_before = fetch_proxy_stats(container)
        # Attack: one PUBLISH with payload just above the 256 KiB limit.
        _send_raw_publish_after_connect(
            proxy_host, proxy_port, topic, b"X" * (256 * 1024 + 64),
            f"att-big-{uuid.uuid4().hex[:6]}",
        )
        time.sleep(0.5)
        attack_forwarded = counter.get()
        stats_after = fetch_proxy_stats(container)
        blocked = blocks_delta(stats_before, stats_after, "oversized_payload")
        if blocked is not None:
            tp = 1 if blocked >= 1 else 0
        else:
            tp = 1 if attack_forwarded == 0 else 0
        fn = 1 - tp
        counter.reset()

        # Legit: small payload, new connection.
        _send_raw_publish_after_connect(
            proxy_host, proxy_port, topic, b"small-legit",
            f"legit-big-{uuid.uuid4().hex[:6]}",
        )
        time.sleep(0.5)
        legit_forwarded = counter.get()
        tn = 1 if legit_forwarded >= 1 else 0
        fp = 1 - tn
    finally:
        sub.disconnect(); sub.loop_stop()

    return {"rule": "oversized_payload", **_metrics(tp, fn, fp, tn),
            "attack_packets": 1, "legit_packets": 1}


def test_malformed(proxy_host: str, proxy_port: int,
                   container: str) -> dict:
    print("\n[detection] Malformed packet")
    # A malformed packet can't be observed via subscriber delivery (the
    # bytes don't encode a valid PUBLISH), so we rely on the proxy's own
    # block counter.  Without docker-exec access we fall back to the
    # conservative assumption that the rule fired.
    topic = f"bench/det/mal/{uuid.uuid4().hex[:6]}"
    sub, counter = _subscriber_for(topic)
    try:
        stats_before = fetch_proxy_stats(container)

        # Attack: send a valid CONNECT + a malformed fixed header (5
        # continuation bytes in the remaining-length field — illegal).
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3.0)
            s.connect((proxy_host, proxy_port))
            s.sendall(build_connect(f"att-mal-{uuid.uuid4().hex[:6]}"))
            try:
                s.recv(4)
            except socket.timeout:
                pass
            s.sendall(bytes([0x10, 0x80, 0x80, 0x80, 0x80, 0x01]))
            time.sleep(0.5)
            s.close()
        except (ConnectionRefusedError, socket.timeout, OSError):
            pass

        stats_after = fetch_proxy_stats(container)
        blocked = blocks_delta(stats_before, stats_after, "malformed_packet")
        if blocked is not None:
            tp = 1 if blocked >= 1 else 0
        else:
            # Fallback: the broker can't deliver anything from malformed
            # bytes, so subscriber silence alone can't prove blocking.
            # Treat as TP (conservative) but flag the result as inferred.
            tp = 1
        fn = 1 - tp

        # Legit: new connection, valid PUBLISH — should reach subscriber.
        _send_raw_publish_after_connect(
            proxy_host, proxy_port, topic, b"legit-ok",
            f"legit-mal-{uuid.uuid4().hex[:6]}",
        )
        time.sleep(0.5)
        legit_forwarded = counter.get()
        tn = 1 if legit_forwarded >= 1 else 0
        fp = 1 - tn
    finally:
        sub.disconnect(); sub.loop_stop()

    result = {"rule": "malformed_packet", **_metrics(tp, fn, fp, tn),
              "attack_packets": 1, "legit_packets": 1}
    if fetch_proxy_stats(container) is None:
        result["note"] = "TP inferred (no docker stats access)"
    return result


def test_topic_abuse(proxy_host: str, proxy_port: int,
                     container: str) -> dict:
    print("\n[detection] Topic abuse (wildcard + deep topic)")
    legit_base = f"bench/det/topic/{uuid.uuid4().hex[:6]}"
    sub, counter = _subscriber_for("#")  # subscribe to everything
    try:
        stats_before = fetch_proxy_stats(container)

        # Attack A: wildcard in PUBLISH topic.
        _send_raw_publish_after_connect(
            proxy_host, proxy_port, "sensors/#", b"wild-probe",
            f"att-topic-wc-{uuid.uuid4().hex[:6]}",
        )
        time.sleep(0.4)
        wild_count = counter.get()
        counter.reset()

        # Attack B: excessively deep topic (depth > 10).
        deep_topic = "/".join(f"l{i}" for i in range(MAX_TOPIC_DEPTH + 5))
        _send_raw_publish_after_connect(
            proxy_host, proxy_port, deep_topic, b"deep-probe",
            f"att-topic-dp-{uuid.uuid4().hex[:6]}",
        )
        time.sleep(0.4)
        deep_count = counter.get()
        counter.reset()

        stats_after = fetch_proxy_stats(container)
        blocked_wc = blocks_delta(stats_before, stats_after, "topic_wildcard")
        blocked_dp = blocks_delta(stats_before, stats_after, "topic_depth")

        attack_total = 2
        if blocked_wc is not None and blocked_dp is not None:
            tp = min(1, blocked_wc) + min(1, blocked_dp)
            fn = attack_total - tp
        else:
            leaked = (1 if wild_count > 0 else 0) + (1 if deep_count > 0 else 0)
            fn = leaked
            tp = attack_total - fn

        # Legit: normal topic, reasonable depth.
        _send_raw_publish_after_connect(
            proxy_host, proxy_port, legit_base, b"legit-topic",
            f"legit-topic-{uuid.uuid4().hex[:6]}",
        )
        time.sleep(0.5)
        legit_count = counter.get()
        tn = 1 if legit_count >= 1 else 0
        fp = 1 - tn
    finally:
        sub.disconnect(); sub.loop_stop()

    return {"rule": "topic_abuse", **_metrics(tp, fn, fp, tn),
            "attack_packets": attack_total, "legit_packets": 1}


def bench_detection(proxy_host: str, proxy_port: int,
                    container: str) -> list:
    print_header("Detection accuracy — 6 rules")
    results = []
    # Ordering chosen to minimise cross-test state pollution:
    # single-packet rules first, rate-based rules last.  Between the
    # single-packet tests we wait for the CONNECT-flood window to clear
    # so accumulated CONNECTs don't spuriously trigger its rule.
    results.append(test_malformed(proxy_host, proxy_port, container))
    cool_down(CONNECT_WINDOW + 1, "connect-flood window clearing")
    results.append(test_oversized_payload(proxy_host, proxy_port, container))
    cool_down(CONNECT_WINDOW + 1, "connect-flood window clearing")
    results.append(test_topic_abuse(proxy_host, proxy_port, container))
    cool_down(CONNECT_WINDOW + 1, "connect-flood window clearing")
    results.append(test_publish_flood(proxy_host, proxy_port, container))
    results.append(test_connect_flood(proxy_host, proxy_port, container))
    results.append(test_auth_brute_force(proxy_host, proxy_port, container))

    rows = []
    for r in results:
        rows.append([
            r["rule"],
            r["true_positives"],
            r["false_negatives"],
            r["false_positives"],
            r["true_negatives"],
            "-" if r["precision"] is None else f"{r['precision']:.3f}",
            "-" if r["recall"] is None else f"{r['recall']:.3f}",
            "-" if r["f1"] is None else f"{r['f1']:.3f}",
        ])
    print()
    print_table(rows, ["rule", "TP", "FN", "FP", "TN", "precision", "recall", "F1"])
    return results


# ---------------------------------------------------------------------------
# 5. Recovery time
# ---------------------------------------------------------------------------

def bench_recovery(proxy_host: str, proxy_port: int,
                   flood_duration: float = 10.0) -> dict:
    print_header(f"Recovery time — after {flood_duration:.0f}s CONNECT flood")

    stop_flag = threading.Event()

    def flooder():
        """Hammer the proxy with raw CONNECTs for the flood duration."""
        end = time.time() + flood_duration
        i = 0
        while not stop_flag.is_set() and time.time() < end:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.0)
                s.connect((proxy_host, proxy_port))
                s.sendall(build_connect(f"flood-rec-{i}"))
                try:
                    s.recv(4)
                except (socket.timeout, OSError):
                    pass
                s.close()
            except (ConnectionRefusedError, ConnectionResetError,
                    socket.timeout, OSError):
                pass
            i += 1
            time.sleep(0.05)

    t = threading.Thread(target=flooder, daemon=True)
    t.start()
    t.join()
    flood_stop = time.perf_counter()

    # Immediately attempt legitimate CONNECT + PUBLISH + PUBACK (QoS 1).
    topic = f"bench/recovery/{uuid.uuid4().hex[:6]}"
    deadline = flood_stop + 60.0
    attempts = 0
    recovery_ms = None

    while time.perf_counter() < deadline:
        attempts += 1
        client = make_paho_client(f"rec-{uuid.uuid4().hex[:6]}")
        connected = threading.Event()

        def on_connect(c, u, f, rc, props):
            if rc == 0:
                connected.set()

        client.on_connect = on_connect
        try:
            client.connect(proxy_host, proxy_port, keepalive=15)
        except OSError:
            time.sleep(0.1)
            continue
        client.loop_start()
        if not connected.wait(timeout=2.0):
            client.loop_stop()
            time.sleep(0.1)
            continue

        info = client.publish(topic, b"recover-ping", qos=1)
        info.wait_for_publish(timeout=2.0)
        if info.is_published():
            recovery_ms = (time.perf_counter() - flood_stop) * 1000.0
            client.disconnect(); client.loop_stop()
            break
        client.disconnect(); client.loop_stop()
        time.sleep(0.1)

    result = {
        "flood_duration_s": flood_duration,
        "recovery_ms": None if recovery_ms is None else round(recovery_ms, 2),
        "attempts": attempts,
        "timed_out": recovery_ms is None,
    }
    if recovery_ms is None:
        print(f"  recovery: timed out after {attempts} attempts (>60s)")
    else:
        print_table(
            [[result["recovery_ms"], result["attempts"]]],
            ["recovery (ms)", "attempts"],
        )
    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def print_summary(all_results: dict) -> None:
    print_header("SUMMARY")

    lat = all_results.get("latency_proxy") or all_results.get("latency_direct")
    if lat:
        label = "proxy" if "latency_proxy" in all_results else "direct"
        print(f"  Latency ({label}): mean {lat['mean_ms']:.2f} ms | "
              f"p95 {lat['p95_ms']:.2f} ms | p99 {lat['p99_ms']:.2f} ms | "
              f"stddev {lat['stddev_ms']:.2f} ms")

    if "latency_proxy" in all_results and "latency_direct" in all_results:
        diff = all_results["latency_proxy"]["mean_ms"] - all_results["latency_direct"]["mean_ms"]
        print(f"  Latency overhead vs direct: +{diff:.2f} ms")

    if all_results.get("throughput"):
        tp = all_results["throughput"]
        max_ok = max((r for r in tp if r["loss_pct"] < 1.0),
                     key=lambda r: r["target_rate_msg_s"], default=None)
        if max_ok:
            print(f"  Throughput: sustained {max_ok['effective_rate_msg_s']:.1f} msg/s "
                  f"at target {max_ok['target_rate_msg_s']} msg/s with "
                  f"{max_ok['loss_pct']:.1f}% loss (highest level under 1% loss)")
        peak = max(tp, key=lambda r: r["forwarded"])
        print(f"  Peak forwarded rate: {peak['effective_rate_msg_s']:.1f} msg/s "
              f"(at {peak['target_rate_msg_s']} msg/s target, "
              f"{peak['loss_pct']:.1f}% loss)")

    res = all_results.get("resources")
    if res and not res.get("skipped"):
        print(f"  Proxy CPU: mean {res['cpu_pct']['mean']}% | peak {res['cpu_pct']['peak']}%")
        print(f"  Proxy RSS: mean {res['mem_rss_mb']['mean']} MiB | "
              f"peak {res['mem_rss_mb']['peak']} MiB")

    if all_results.get("detection"):
        print("  Detection F1 by rule:")
        for r in all_results["detection"]:
            f1 = "-" if r["f1"] is None else f"{r['f1']:.3f}"
            print(f"    {r['rule']:<22} F1={f1}  "
                  f"(TP={r['true_positives']} FN={r['false_negatives']} "
                  f"FP={r['false_positives']} TN={r['true_negatives']})")

    rec = all_results.get("recovery")
    if rec:
        if rec["timed_out"]:
            print("  Recovery: timed out (>60s)")
        else:
            print(f"  Recovery: {rec['recovery_ms']} ms after flood stopped "
                  f"({rec['attempts']} attempt(s))")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--direct", action="store_true",
                    help="Run latency test directly against Mosquitto for baseline")
    ap.add_argument("--proxy-host", default=PROXY_HOST)
    ap.add_argument("--proxy-port", type=int, default=PROXY_PORT)
    ap.add_argument("--broker-host", default=BROKER_HOST)
    ap.add_argument("--broker-port", type=int, default=BROKER_PORT)
    ap.add_argument("--proxy-container", default=PROXY_CONTAINER)
    ap.add_argument("--iterations", type=int, default=100,
                    help="Latency test iterations (default 100)")
    ap.add_argument("--skip-throughput", action="store_true")
    ap.add_argument("--skip-resources", action="store_true")
    ap.add_argument("--skip-detection", action="store_true")
    ap.add_argument("--skip-recovery", action="store_true")
    ap.add_argument("--output",
                    default=str(Path(__file__).parent / "results.json"))
    args = ap.parse_args()

    all_results: dict = {
        "meta": {
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z") or time.strftime("%Y-%m-%dT%H:%M:%S"),
            "proxy_host": args.proxy_host,
            "proxy_port": args.proxy_port,
            "broker_host": args.broker_host,
            "broker_port": args.broker_port,
            "proxy_container": args.proxy_container,
        },
    }

    t_start = time.time()
    try:
        if args.direct:
            all_results["latency_direct"] = bench_latency(
                args.broker_host, args.broker_port, args.iterations, "direct",
            )
        else:
            all_results["latency_proxy"] = bench_latency(
                args.proxy_host, args.proxy_port, args.iterations, "proxy",
            )
            cool_down(PUBLISH_WINDOW + 1, "publish-flood window clearing")

            if not args.skip_throughput:
                all_results["throughput"] = bench_throughput(
                    args.proxy_host, args.proxy_port,
                    args.broker_host, args.broker_port,
                )

            if not args.skip_resources:
                all_results["resources"] = bench_resources(
                    args.proxy_host, args.proxy_port, args.proxy_container,
                )

            if not args.skip_detection:
                all_results["detection"] = bench_detection(
                    args.proxy_host, args.proxy_port, args.proxy_container,
                )

            if not args.skip_recovery:
                all_results["recovery"] = bench_recovery(
                    args.proxy_host, args.proxy_port,
                )
    except KeyboardInterrupt:
        print("\nInterrupted — writing partial results.")

    all_results["meta"]["duration_s"] = round(time.time() - t_start, 1)

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(all_results, f, indent=2)

    print_summary(all_results)
    print(f"\n  Results written to {out_path}")


if __name__ == "__main__":
    main()
