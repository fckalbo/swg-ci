"""Optional sidecar webhook. Default pager is Alertmanager → alert-webhook-sink."""

from __future__ import annotations

import os

import httpx

from ..types import ChannelId, DeliveryResult, Event


class WebhookChannel:
    def __init__(self, url: str | None = None) -> None:
        self._url = (url if url is not None else os.getenv("NOTIFICATION_WEBHOOK_URL") or "").strip()

    async def deliver(self, event: Event) -> DeliveryResult:
        if not self._url:
            return DeliveryResult(
                channel=ChannelId.WEBHOOK,
                ok=True,
                skipped=True,
                detail="disabled_am_is_pager",
            )
        if not event.active:
            return DeliveryResult(channel=ChannelId.WEBHOOK, ok=True, skipped=True)
        payload = {
            "event_id": event.event_id,
            "domain": event.domain.value,
            "severity": event.severity.value,
            "summary": event.summary,
            "fields": event.fields,
            "emitted_at": event.emitted_at,
        }
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(3.0)) as client:
                response = await client.post(self._url, json=payload)
            ok = response.status_code < 400
            return DeliveryResult(
                channel=ChannelId.WEBHOOK,
                ok=ok,
                detail=f"HTTP {response.status_code}",
            )
        except httpx.RequestError as exc:
            return DeliveryResult(channel=ChannelId.WEBHOOK, ok=False, detail=str(exc)[:200])
