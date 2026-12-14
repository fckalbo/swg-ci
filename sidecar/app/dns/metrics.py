"""Prometheus metrics for DNS blocking (M1 PR2)."""

from __future__ import annotations

from prometheus_client import Counter, Gauge

from .. import config

amastan_dns_block_total = Counter(
    "amastan_dns_block_total",
    "DNS block mutations by action",
    labelnames=("action",),
)

amastan_blocky_up = Gauge(
    "amastan_blocky_up",
    "1 if last Blocky API probe succeeded, else 0",
)


# S8: lets BlockyDown fire only when DNS blocking is switched on (Blocky is not started when off).
amastan_dns_blocking_enabled = Gauge(
    "amastan_dns_blocking_enabled",
    "1 when FF_DNS_BLOCKING_ENABLED is on (Blocky expected to run), else 0",
)
amastan_dns_blocking_enabled.set(1 if config.FF_DNS_BLOCKING_ENABLED else 0)


def set_blocky_up(ok: bool) -> None:
    amastan_blocky_up.set(1 if ok else 0)


def bump_dns_block(action: str) -> None:
    amastan_dns_block_total.labels(action=action or "unknown").inc()
