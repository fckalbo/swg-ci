"""NotificationService.publish is the only public emit path."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from .catalog import get_entry, render_summary
from .channels.admin_banner import AdminBannerChannel
from .channels.prometheus import PrometheusChannel
from .channels.webhook import WebhookChannel
from .policy import RoutingPolicy, load_routing_policy
from .types import ChannelId, DeliveryResult, Event, Severity

logger = logging.getLogger(__name__)


class UnknownEventError(ValueError):
    """Raised when publish() is called with an id not in EVENT_CATALOG."""


@dataclass
class PublishResult:
    event: Event
    deliveries: list[DeliveryResult] = field(default_factory=list)
    muted_banner: bool = False


class NotificationService:
    def __init__(
        self,
        policy: RoutingPolicy | None = None,
        channels: dict[ChannelId, Any] | None = None,
    ) -> None:
        self._policy = policy
        self._channels = channels or {
            ChannelId.PROMETHEUS: PrometheusChannel(),
            ChannelId.ADMIN_BANNER: AdminBannerChannel(),
            ChannelId.WEBHOOK: WebhookChannel(),
        }

    @property
    def policy(self) -> RoutingPolicy:
        if self._policy is None:
            self._policy = load_routing_policy()
        return self._policy

    def reload_policy(self) -> RoutingPolicy:
        self._policy = load_routing_policy()
        return self._policy

    async def publish(self, event_id: str, **fields: Any) -> PublishResult:
        """Emit a catalog event to policy-selected sidecar channels.

        ``active=False`` clears prometheus/banner for that event_id.
        Mute skips the admin_banner channel only (AM remains the pager).
        """
        try:
            entry = get_entry(event_id)
        except KeyError as exc:
            raise UnknownEventError(str(exc)) from exc

        active = bool(fields.pop("active", True))
        severity_raw = fields.pop("severity", None)
        if severity_raw is None:
            severity = entry.default_severity
        else:
            severity = Severity(str(severity_raw))
        summary = str(fields.pop("summary", "") or render_summary(event_id, fields))
        event = Event(
            event_id=event_id,
            domain=entry.domain,
            severity=severity,
            summary=summary,
            fields=dict(fields),
            active=active,
        )
        if active:
            from ..error_codes.logging import maybe_log_notification

            maybe_log_notification(event_id, detail=summary, severity=severity.value)
        chosen = self.policy.channels_for(entry.domain, event_id)
        muted_banner = event_id in self.policy.mute
        deliveries: list[DeliveryResult] = []
        for channel_id in chosen:
            channel = self._channels.get(channel_id)
            if channel is None:
                deliveries.append(
                    DeliveryResult(channel=channel_id, ok=False, detail="channel_not_configured")
                )
                continue
            try:
                result = await channel.deliver(event)
            except Exception as exc:
                logger.warning(
                    "notification channel %s failed for %s",
                    channel_id.value,
                    event_id,
                    exc_info=True,
                )
                result = DeliveryResult(channel=channel_id, ok=False, detail=str(exc)[:200])
            deliveries.append(result)
        await _record_in_inbox(event)
        return PublishResult(event=event, deliveries=deliveries, muted_banner=muted_banner)


async def _record_in_inbox(event: Event) -> None:
    """Every catalog event also lands in the admin inbox (active opens, inactive resolves)."""
    try:
        from . import inbox

        key = f"evt:{event.event_id}"
        if event.event_id in inbox.EVENT_ONLY_NAMES:
            await inbox.resolve(key)  # an event, not a problem (W8 R3): never an open inbox row
            return
        if event.active:
            await inbox.upsert_firing(
                key, source="sidecar", name=event.event_id, severity=event.severity.value, summary=event.summary
            )
        else:
            await inbox.resolve(key)
    except Exception:
        logger.warning("notification inbox write failed for %s", event.event_id, exc_info=True)


_SERVICE: NotificationService | None = None


def get_notification_service() -> NotificationService:
    global _SERVICE
    if _SERVICE is None:
        _SERVICE = NotificationService()
    return _SERVICE
