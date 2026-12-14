"""Prometheus metrics for M2 correlator."""

from __future__ import annotations

from prometheus_client import Counter, Gauge

amastan_cases_upsert_total = Counter(
    "amastan_cases_upsert_total",
    "Investigation case upserts by event kind",
    labelnames=("kind",),
)

amastan_correlator_lag = Gauge(
    "amastan_correlator_lag_seconds",
    "Age of last consumed amastan:events entry (approximate)",
)

amastan_correlator_up = Gauge(
    "amastan_correlator_up",
    "1 if correlator loop is running on this worker",
)
