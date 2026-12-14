"""Prometheus metrics for M3 sensors (never gate /ready)."""

from __future__ import annotations

from prometheus_client import Counter, Gauge

amastan_opa_up = Gauge(
    "amastan_opa_up",
    "1 if OPA health probe succeeded (0 when down or disabled)",
)

amastan_opa_decide_total = Counter(
    "amastan_opa_decide_total",
    "OPA evaluate calls via sidecar facade",
    ["result"],
)

amastan_casb_decide_total = Counter(
    "amastan_casb_decide_total",
    "CASB-lite decide calls",
    ["action"],
)

amastan_policy_packs = Gauge(
    "amastan_policy_packs",
    "Count of imported policy packs in Mongo",
)

amastan_audit_bundle_total = Counter(
    "amastan_audit_bundle_total",
    "Audit bundle ZIP creations",
    ["result"],
)


def set_opa_up(up: bool) -> None:
    amastan_opa_up.set(1.0 if up else 0.0)


def bump_opa(result: str) -> None:
    amastan_opa_decide_total.labels(result=(result or "unknown")[:32]).inc()


def bump_casb(action: str) -> None:
    amastan_casb_decide_total.labels(action=(action or "unknown")[:32]).inc()


def set_packs_count(n: int) -> None:
    amastan_policy_packs.set(max(0, int(n)))


def bump_bundle(result: str) -> None:
    amastan_audit_bundle_total.labels(result=(result or "unknown")[:32]).inc()
