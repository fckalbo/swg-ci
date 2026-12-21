"""Customer log export configuration (Redis-backed)."""

from __future__ import annotations

import json
import logging
from typing import Any

from .. import database

logger = logging.getLogger(__name__)

_CONFIG_KEY = "swg:integrations:log_export"
_DEFAULT: dict[str, Any] = {
    "enabled": False,
    "destination_type": "none",
    "webhook_url": "",
    "syslog_host": "",
    "syslog_port": 514,
    "format": "json",  # json | cef | leef
    "include_investigation_cases": True,
    "include_notifications": True,
    "batch_size": 100,
    "batch_interval_sec": 5,
    "circuit_state": "closed",
    "last_error": "",
    "buffer_pct": 0,
    # Honesty — never claim on-box SIEM replacement
    "honesty": (
        "Sends to your SIEM — does not replace SIEM. "
        "Off-box CEF/LEEF/JSON only; not WORM/HSM storage."
    ),
}


async def get_log_export_config() -> dict[str, Any]:
    r = database.redis_client
    if r is None:
        return dict(_DEFAULT)
    try:
        raw = await r.get(_CONFIG_KEY)
        if not raw:
            return dict(_DEFAULT)
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {**_DEFAULT, **parsed}
    except Exception:
        logger.warning("log export config load failed", exc_info=True)
    return dict(_DEFAULT)


async def save_log_export_config(data: dict[str, Any]) -> dict[str, Any]:
    r = database.redis_client
    if r is None:
        raise RuntimeError("Redis not available")
    current = await get_log_export_config()
    merged = {**current, **data}
    await r.set(_CONFIG_KEY, json.dumps(merged))
    return merged


def mask_webhook_url(url: str | None) -> str:
    """``scheme://host[:port]`` only. The path and query can carry a token: never any of it."""
    from urllib.parse import urlsplit

    url = (url or "").strip()
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    scheme = (parts.scheme or "").lower()
    return f"{scheme}://{host}{f':{port}' if port else ''}"


def circuit_closed_fields() -> dict[str, Any]:
    """Fields that close the SIEM delivery circuit (success, Save, or a successful Test)."""
    return {
        "circuit_state": "closed",
        "last_error": "",
        "circuit_opened_at": None,
        "circuit_retry_at": None,
        "circuit_probe_failures": 0,
    }


def sample_export_event() -> dict[str, Any]:
    """Example SIEM payload for admin download (includes One Story case fields)."""
    return {
        "schema_version": 1,
        "timestamp": "2026-06-22T12:00:00Z",
        "event_type": "investigation_case",
        "channel": "web",
        "url": "freewebcounter.com",
        "verdict": "open",
        "tenant_id": "global",
        "user_id": r"CORP\Administrator",
        "details": {
            "case_id": "sample-case-id",
            "device_id": "3da96525-e544-4f88-a9a4-47b31ab31b62",
            "hostname": "WIN11-01",
            "hosts": ["freewebcounter.com"],
            "trace_id": "sample-trace",
            "files": [{"sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}],
        },
        "source": {"collection": "investigation_cases", "mongo_id": "sample-case-id"},
        "honesty": (
            "Sends to your SIEM — does not replace SIEM. "
            "Off-box CEF/LEEF/JSON only; not WORM/HSM storage."
        ),
    }


def normalize_format(fmt: str | None) -> str:
    f = (fmt or "json").strip().lower()
    return f if f in ("json", "cef", "leef") else "json"


def enterprise_sku_ok() -> bool:
    """Soft SKU gate: Community/OSS may configure for lab; honesty marks Enterprise."""
    from .. import config

    sku = (getattr(config, "SWG_SKU", None) or "community-lite").strip().lower()
    return sku not in ("sku-25", "community-lite", "community-standard", "oss", "community")
