"""Prometheus exposition helpers for Gunicorn multiprocess mode."""
from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)


def metrics_payload() -> bytes:
    """Return Prometheus text exposition; aggregates workers when multiproc dir is set."""
    from prometheus_client import REGISTRY, CollectorRegistry, generate_latest

    multiproc_dir = (os.environ.get("PROMETHEUS_MULTIPROC_DIR") or "").strip()
    if not multiproc_dir:
        return generate_latest(REGISTRY)

    from prometheus_client import multiprocess

    registry = CollectorRegistry()
    multiprocess.MultiProcessCollector(registry)
    return generate_latest(registry)
