"""Prometheus metrics for threat intel (M1 PR3)."""

from __future__ import annotations

import time

from prometheus_client import Gauge

from .. import config

amastan_intel_sync_age_seconds = Gauge(
    "amastan_intel_sync_age_seconds",
    "Seconds since last successful intel sync (0 if never / unknown)",
)

# OPS-06: the alert needs the time of the last sync that brought lists, not an age: an age is a
# snapshot taken when it is written and never grows between syncs. "max": the value only moves
# forward, and a dead Gunicorn worker's last value is still the box's last sync.
amastan_intel_last_sync_timestamp_seconds = Gauge(
    "amastan_intel_last_sync_timestamp_seconds",
    "Unix time of the last intel sync that brought IOC lists (0 = none since start)",
    multiprocess_mode="max",
)

# 1 when this box runs the intel sync (threat feed or intel facade on). Gates IntelFeedsStale.
amastan_intel_sync_enabled = Gauge(
    "amastan_intel_sync_enabled",
    "1 when the scheduled intel sync is enabled on this box",
    multiprocess_mode="livemax",
)
amastan_intel_sync_enabled.set(1 if (config.FF_INTEL_ENABLED or config.THREAT_FEED_ENABLED) else 0)

amastan_intel_ioc_total = Gauge(
    "amastan_intel_ioc_total",
    "Active IOC counts by kind",
    labelnames=("kind",),
)

amastan_intel_airgap = Gauge(
    "amastan_intel_airgap",
    "1 if last sync used air-gap mirror path",
)


def set_sync_age_from_epoch(synced_at_epoch: float | None) -> None:
    if not synced_at_epoch:
        amastan_intel_sync_age_seconds.set(0)
        return
    age = max(0.0, time.time() - float(synced_at_epoch))
    amastan_intel_sync_age_seconds.set(age)


def set_last_sync_epoch(synced_at_epoch: float | None) -> None:
    """Publish the time of the last sync that brought lists (None/0 = unknown: leave as is)."""
    if synced_at_epoch:
        amastan_intel_last_sync_timestamp_seconds.set(float(synced_at_epoch))
