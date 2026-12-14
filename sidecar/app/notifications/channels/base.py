"""Channel protocol. Implementations live only under notifications/channels/."""

from __future__ import annotations

from typing import Protocol

from ..types import DeliveryResult, Event


class NotificationChannel(Protocol):
    async def deliver(self, event: Event) -> DeliveryResult:
        """Deliver or skip. Never raise into feature callers — service logs failures."""
