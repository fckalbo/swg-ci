"""Sidecar → dlp-engine thin client. Default off (DLP_ENGINE_URL empty)."""

from __future__ import annotations

import logging
from typing import Any

import httpx
from prometheus_client import Counter

from .. import config

logger = logging.getLogger(__name__)

swg_dlp_engine_endpoint_batch_total = Counter(
    "swg_dlp_engine_endpoint_batch_total",
    "Pilot endpoint-batch decide path via dlp-engine",
    ["result"],
)


def engine_enabled() -> bool:
    return bool((getattr(config, "DLP_ENGINE_URL", None) or "").strip())


def classify_proxy_allowed() -> bool:
    """Hot-path /classify/fast must stay local until DLP_ENGINE_CLASSIFY measured."""
    return bool(getattr(config, "DLP_ENGINE_CLASSIFY", False)) and engine_enabled()


async def engine_decide_endpoint_batch(
    *,
    tenant_id: str,
    device_id: str | None,
    events: list[dict[str, Any]],
    license_features: list[str] | None = None,
) -> dict[str, Any] | None:
    if not engine_enabled():
        swg_dlp_engine_endpoint_batch_total.labels(result="disabled").inc()
        return None
    base = config.DLP_ENGINE_URL.rstrip("/")
    headers = {}
    token = (getattr(config, "DLP_ENGINE_INTERNAL_TOKEN", None) or "").strip()
    if token:
        headers["X-SWG-Internal-Token"] = token
    payload = {
        "tenant_id": tenant_id,
        "device_id": device_id,
        "events": events,
        "license_features": license_features or [],
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.post(f"{base}/internal/v1/decide/endpoint-batch", json=payload, headers=headers)
            if r.status_code >= 400:
                logger.warning("dlp-engine decide failed status=%s", r.status_code)
                swg_dlp_engine_endpoint_batch_total.labels(result="error").inc()
                return None
            swg_dlp_engine_endpoint_batch_total.labels(result="ok").inc()
            return r.json()
    except Exception:
        logger.warning("dlp-engine decide unreachable", exc_info=True)
        swg_dlp_engine_endpoint_batch_total.labels(result="fallback").inc()
        return None
