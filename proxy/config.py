"""Configurable thresholds for the MQTT security proxy."""

from dataclasses import dataclass


@dataclass
class ProxyConfig:
    # CONNECT flood: max connects per IP in window
    connect_max: int = 5
    connect_window: float = 10.0  # seconds

    # PUBLISH flood: max publishes per client in window
    publish_max: int = 50
    publish_window: float = 10.0

    # Auth brute-force: max failed CONNECTs per IP in window
    auth_fail_max: int = 3
    auth_fail_window: float = 60.0

    # Oversized payload
    max_payload_bytes: int = 256 * 1024  # 256 KB

    # Topic abuse
    max_topic_depth: int = 10  # max '/' separated levels
    block_wildcard_publish: bool = True  # block PUBLISH to '#' or '+' topics

    # Malformed packets — handled by the parser raising MQTTParseError,
    # but we expose this flag so the rules engine can be toggled.
    reject_malformed: bool = True


DEFAULT_CONFIG = ProxyConfig()
