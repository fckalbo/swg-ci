"""Redis banner for the Health page. Key: swg:notifications:banner."""

from __future__ import annotations

import json

from ... import database
from ...redis_call import redis_call, redis_call_or_none
from ..types import BANNER_REDIS_KEY, ChannelId, DeliveryResult, Event


class AdminBannerChannel:
    async def deliver(self, event: Event) -> DeliveryResult:
        if database.redis_client is None:
            return DeliveryResult(
                channel=ChannelId.ADMIN_BANNER,
                ok=False,
                detail="redis_unavailable",
            )
        if not event.active:
            raw = await redis_call_or_none(database.redis_client.get, BANNER_REDIS_KEY)
            if raw is None:
                return DeliveryResult(channel=ChannelId.ADMIN_BANNER, ok=True, skipped=True)
            try:
                current = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8"))
            except (TypeError, ValueError, AttributeError):
                current = {}
            if current.get("event_id") != event.event_id:
                return DeliveryResult(channel=ChannelId.ADMIN_BANNER, ok=True, skipped=True)
            await redis_call(database.redis_client.delete, BANNER_REDIS_KEY)
            return DeliveryResult(channel=ChannelId.ADMIN_BANNER, ok=True, detail="cleared")

        payload = {
            "event_id": event.event_id,
            "domain": event.domain.value,
            "severity": event.severity.value,
            "summary": event.summary,
            "fields": event.fields,
            "updated_at": event.emitted_at,
        }
        await redis_call(
            database.redis_client.set,
            BANNER_REDIS_KEY,
            json.dumps(payload, default=str),
        )
        return DeliveryResult(channel=ChannelId.ADMIN_BANNER, ok=True)
