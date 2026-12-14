"""Prometheus metrics for Pomerium / ZTNA (never gate /ready)."""

from __future__ import annotations

from prometheus_client import Counter, Gauge

amastan_pomerium_up = Gauge(
    "amastan_pomerium_up",
    "1 if Pomerium health probe succeeded (0 when down or ZTNA disabled)",
)

amastan_ztna_apps = Gauge(
    "amastan_ztna_apps",
    "Count of configured private apps in Mongo ztna_apps",
)

amastan_ztna_auth_total = Counter(
    "amastan_ztna_auth_total",
    "ZTNA grant/deny lab/operator events emitted toward correlator",
    ["result"],
)


def set_pomerium_up(up: bool) -> None:
    amastan_pomerium_up.set(1.0 if up else 0.0)


def set_apps_count(n: int) -> None:
    amastan_ztna_apps.set(max(0, int(n)))


def bump_auth(result: str) -> None:
    amastan_ztna_auth_total.labels(result=(result or "unknown")[:32]).inc()
