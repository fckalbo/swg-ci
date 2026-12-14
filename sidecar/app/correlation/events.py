"""Emit sensor events onto Redis stream ``amastan:events`` (M2).

Writers only XADD. Only the correlator upserts ``investigation_cases``.
Never XADD AV/DNS into the DLP tap stream.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any

from .. import config, database
from ..redis_call import redis_call_or_none

logger = logging.getLogger(__name__)

STREAM = "amastan:events"
TRACE_PREFIX = "trace:"


def new_trace_id() -> str:
    return uuid.uuid4().hex


async def emit_event(
    *,
    kind: str,
    tenant_id: str = "global",
    trace_id: str | None = None,
    person: str | None = None,
    device_id: str | None = None,
    host: str | None = None,
    hostname: str | None = None,
    site: str | None = None,
    qname: str | None = None,
    sha256: str | None = None,
    signature: str | None = None,
    verdict: str | None = None,
    dlp_event_id: str | None = None,
    summary: str | None = None,
    source_type: str | None = None,
    extra: dict[str, Any] | None = None,
) -> str | None:
    """XADD one event. Returns trace_id or None if Redis/flag off."""
    if not config.FF_CORRELATOR_ENABLED:
        return None
    if database.redis_client is None:
        return None
    tid = (trace_id or "").strip() or new_trace_id()
    tenant = (tenant_id or "global").strip() or "global"
    host_n = (host or "").strip().lower().rstrip(".") or None
    qname_n = (qname or host_n or "").strip().lower().rstrip(".") or None
    st = (source_type or "").strip().lower() or None
    if st not in (None, "live", "seed"):
        st = "live"
    payload: dict[str, Any] = {
        "kind": (kind or "unknown").strip() or "unknown",
        "tenant_id": tenant,
        "trace_id": tid,
        "ts": time.time(),
        "person": (person or "").strip() or None,
        "device_id": (device_id or "").strip() or None,
        "hostname": (hostname or "").strip() or None,
        "site": (site or "").strip() or None,
        "host": host_n,
        "qname": qname_n,
        "sha256": (sha256 or "").strip().lower() or None,
        "signature": (signature or "").strip() or None,
        "verdict": (verdict or "").strip().lower() or None,
        "dlp_event_id": (dlp_event_id or "").strip() or None,
        "summary": (summary or "").strip() or None,
        "source_type": st,
    }
    if extra:
        payload["extra"] = extra
    fields = {k: (v if isinstance(v, str) else json.dumps(v, default=str)) for k, v in payload.items() if v is not None}
    try:
        await redis_call_or_none(
            database.redis_client.xadd,
            STREAM,
            fields,
            maxlen=int(config.CORRELATOR_STREAM_MAXLEN),
            approximate=True,
        )
        # Short-lived trace index for debug / join hints
        await redis_call_or_none(
            database.redis_client.setex,
            f"{TRACE_PREFIX}{tid}",
            int(config.CORRELATOR_TRACE_TTL_SECONDS),
            payload.get("kind") or "event",
        )
    except Exception as exc:
        logger.debug("amastan:events emit skipped: %s", exc)
        return None
    return tid
