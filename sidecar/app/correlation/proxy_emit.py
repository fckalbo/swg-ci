"""PR14: emit proxy.block onto amastan:events from sidecar classify (never Wasm→Redis)."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

from .. import config, database
from ..redis_call import redis_call_or_none
from . import events as corr_events

logger = logging.getLogger(__name__)


def _host_from_url(url: str) -> str | None:
    raw = (url or "").strip()
    if not raw:
        return None
    try:
        if "://" not in raw:
            raw = f"http://{raw}"
        host = (urlparse(raw).hostname or "").strip().lower().rstrip(".")
        return host or None
    except Exception:
        return None


async def maybe_emit_proxy_block(
    *,
    tenant_id: str,
    url: str,
    reason: str | None = None,
    person: str | None = None,
    device_id: str | None = None,
    hostname: str | None = None,
    trace_id: str | None = None,
) -> str | None:
    """Throttled XADD proxy.block. Safe to call from classify hot path (best-effort)."""
    if not config.FF_CORRELATOR_ENABLED:
        return None
    if database.redis_client is None:
        return None
    host = _host_from_url(url)
    if not host:
        return None
    tenant = (tenant_id or "global").strip() or "global"
    ttl = max(15, int(getattr(config, "CORRELATOR_PROXY_BLOCK_EMIT_SECONDS", 60)))
    throttle_key = f"proxy:case_emit:{tenant}:{host}"
    try:
        acquired = await redis_call_or_none(
            database.redis_client.set, throttle_key, "1", nx=True, ex=ttl
        )
        if not acquired:
            return None
        reason_s = (reason or "block").strip() or "block"
        return await corr_events.emit_event(
            kind="proxy.block",
            tenant_id=tenant,
            trace_id=trace_id,
            person=person,
            device_id=device_id,
            hostname=hostname,
            host=host,
            qname=host,
            site=getattr(config, "CASE_ASSEMBLY_SITE_ID", None),
            verdict="block",
            summary=f"proxy block {host} ({reason_s})",
            source_type="live",
            extra={"reason": reason_s},
        )
    except Exception:
        logger.debug("proxy.block emit skipped", exc_info=True)
        return None


def schedule_proxy_block_emit(
    background_tasks: Any,
    **kwargs: Any,
) -> None:
    """Fire-and-forget from FastAPI BackgroundTasks."""
    if background_tasks is None:
        return
    try:
        background_tasks.add_task(maybe_emit_proxy_block, **kwargs)
    except Exception:
        logger.debug("proxy.block schedule skipped", exc_info=True)
