"""Host-agent security: rate limits, payload bounds, safe subprocess."""

from __future__ import annotations

import logging
import threading
import time

logger = logging.getLogger(__name__)

MAX_DESIRED_JSON_BYTES = 32_768
REQUEST_RATE_LIMIT = 60  # per window (all endpoints)
REQUEST_RATE_WINDOW_SEC = 60.0
MUTATION_RATE_LIMIT = 10  # per window
MUTATION_RATE_WINDOW_SEC = 60.0

_rate_lock = threading.Lock()
_request_rate_timestamps: list[float] = []
_rate_timestamps: list[float] = []


def check_request_rate_limit() -> None:
    """Reject bursty traffic on any host-agent endpoint."""
    now = time.monotonic()
    with _rate_lock:
        global _request_rate_timestamps
        _request_rate_timestamps = [
            t for t in _request_rate_timestamps if now - t < REQUEST_RATE_WINDOW_SEC
        ]
        if len(_request_rate_timestamps) >= REQUEST_RATE_LIMIT:
            logger.warning("host-agent request rate limit exceeded")
            raise PermissionError("request rate limit exceeded")
        _request_rate_timestamps.append(now)


def check_mutation_rate_limit() -> None:
    """Reject bursty netplan mutations (apply/confirm/rollback/desired)."""
    now = time.monotonic()
    with _rate_lock:
        global _rate_timestamps
        _rate_timestamps = [t for t in _rate_timestamps if now - t < MUTATION_RATE_WINDOW_SEC]
        if len(_rate_timestamps) >= MUTATION_RATE_LIMIT:
            logger.warning("host-agent mutation rate limit exceeded")
            raise PermissionError("mutation rate limit exceeded")
        _rate_timestamps.append(now)


def validate_payload_size(raw: bytes) -> None:
    if len(raw) > MAX_DESIRED_JSON_BYTES:
        raise ValueError(f"payload exceeds {MAX_DESIRED_JSON_BYTES} bytes")
