"""One Redis Pub/Sub subscription kept alive through Redis outages (whitelist / blocklist replicas).

Before: a subscription that could not connect, or lost Redis mid-read, ended its task for good. A worker
started while Redis was down, or that lived through an outage, then never heard replica reloads again
until it restarted (proof33 item 2d / diag18). Now it subscribes again after a bounded backoff.
Classify does not depend on it for safety: it compares the replica with ``swg:policy_generation`` on
every request (F-108) and fails closed while Redis is down.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from . import database
from .redis_call import REDIS_OUTAGE_ERRORS

logger = logging.getLogger(__name__)

# Bounded backoff between subscription attempts: 1 s, doubling, at most 30 s.
RETRY_FIRST_SECONDS = 1.0
RETRY_MAX_SECONDS = 30.0


def _shutting_down() -> bool:
    ev = database.shutdown_event
    return ev is not None and ev.is_set()


async def run_subscription(
    channel: str,
    handle: Callable[[str], Awaitable[None]],
    *,
    what: str,
    on_client: Callable[[Any], None],
) -> None:
    """Subscribe to ``channel`` and pass each message's string data to ``handle`` until shutdown.

    ``on_client`` receives each dedicated client (and ``None`` once it is closed) so the owner can close
    it at shutdown. A Redis outage while subscribing or reading ends that client and subscribes again
    after the backoff; other errors end the task as before.
    """
    from .redis_client import create_async_redis_client

    delay = RETRY_FIRST_SECONDS
    while not _shutting_down():
        client = create_async_redis_client()
        on_client(client)
        pubsub = client.pubsub(ignore_subscribe_messages=True)
        try:
            await pubsub.subscribe(channel)
            logger.info("Subscribed to %s channel=%s", what, channel)
            delay = RETRY_FIRST_SECONDS
            while not _shutting_down():
                try:
                    msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                except asyncio.CancelledError:
                    return
                if msg is None or msg.get("type") != "message":
                    continue
                data = msg.get("data")
                if isinstance(data, str):
                    await handle(data)
            return
        except REDIS_OUTAGE_ERRORS as exc:
            # One warning when a subscription is lost; quieter while the outage lasts.
            log = logger.warning if delay == RETRY_FIRST_SECONDS else logger.debug
            log("%s: Redis not answering (%s); subscribing again in %.0f s", what, type(exc).__name__, delay)
        finally:
            with contextlib.suppress(Exception):
                await pubsub.unsubscribe(channel)
            with contextlib.suppress(Exception):
                await pubsub.close()
            with contextlib.suppress(Exception):
                await client.aclose()
            on_client(None)
        await asyncio.sleep(delay)
        delay = min(delay * 2, RETRY_MAX_SECONDS)
