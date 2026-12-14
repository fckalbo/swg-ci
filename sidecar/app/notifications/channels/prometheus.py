"""Observe sidecar notification gauges. Do not own swg_cert_days_to_expiry.

That leaf-expiry gauge is published by cert-rotator. Alertmanager rules already
page on it. This channel only sets swg_notification_active for catalog events.
"""

from __future__ import annotations

from prometheus_client import REGISTRY, Gauge

from ..types import ChannelId, DeliveryResult, Event

_GAUGE_NAME = "swg_notification_active"


def _active_gauge() -> Gauge:
    existing = REGISTRY._names_to_collectors.get(_GAUGE_NAME)  # noqa: SLF001
    if existing is not None:
        return existing  # type: ignore[return-value]
    return Gauge(
        _GAUGE_NAME,
        "Sidecar catalog notification is active (1) or cleared (0)",
        ["event_id", "domain", "severity"],
    )


class PrometheusChannel:
    async def deliver(self, event: Event) -> DeliveryResult:
        gauge = _active_gauge()
        gauge.labels(
            event_id=event.event_id,
            domain=event.domain.value,
            severity=event.severity.value,
        ).set(1.0 if event.active else 0.0)
        return DeliveryResult(channel=ChannelId.PROMETHEUS, ok=True)
