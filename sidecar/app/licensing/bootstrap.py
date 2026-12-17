"""Startup license activation from SWG_LICENSE_KEY or DEV_MODE auto-mint."""

from __future__ import annotations

import logging
import time
from pathlib import Path

from .. import config
from ..redis_call import REDIS_OUTAGE_ERRORS
from .manager import LicenseManager
from .schema import LicenseStatus
from .verify import issue_license_token_for_tests

logger = logging.getLogger(__name__)

_DEV_FEATURES = [
    "category_blocking",
    "shadow_it_analytics",
    "email_filtering",
    "dlp_scanning",
    "dlp_endpoint_visibility",
    "dlp_endpoint_enforce",
    "dlp_partner_ingest",
    "msp_fleet",
    "genai_usage_report",
]


def _dev_private_key_pem() -> str | None:
    candidates = [
        Path(config.SWG_LICENSE_PUBLIC_KEY_PATH).with_suffix(".pem"),
        Path(__file__).resolve().parents[2] / "config" / "license" / "vendor_ed25519.pem",
        Path("/config/license/vendor_ed25519.pem"),
    ]
    for path in candidates:
        if path.is_file():
            return path.read_text(encoding="utf-8")
    return None


def mint_dev_license_token() -> str | None:
    """Sign a pack-aware dev license using the mounted vendor Ed25519 key."""
    priv = _dev_private_key_pem()
    if not priv:
        logger.warning("Dev license mint skipped — vendor_ed25519.pem not found")
        return None
    now = int(time.time())
    sku = (config.SWG_SKU or "community-lite").lower()
    pack = (config.SWG_PACK_TYPE or "").lower()
    is_oss = sku in ("sku-25", "community-lite", "oss") or pack in ("oss", "community_lite")
    max_users = int(config.SWG_MAX_USERS) if is_oss else max(int(config.SWG_MAX_USERS), 500)
    if is_oss:
        max_users = min(max_users, 25)
    payload = {
        "lic_id": "lic-dev-oss" if is_oss else "lic-dev-enterprise",
        "deployment_id": "dep-local-dev",
        "customer_name": "OSS Community" if is_oss else "Dev Enterprise",
        "tenant_id": "global",
        "issued_at": now - 3600,
        "expires_at": now + 86400 * 365 * 2,
        "max_users": max_users,
        "max_tenants": 1 if is_oss else 10,
        "max_endpoints": max_users if is_oss else 50,
        "pack_type": "community_lite" if is_oss else (pack or "business"),
        "enabled_features": list(_DEV_FEATURES),
        "jti": f"dev-bootstrap-{now}",
    }
    return issue_license_token_for_tests(payload, private_key_pem=priv)


async def ensure_license_from_env() -> None:
    """Activate ``SWG_LICENSE_KEY`` (or auto-mint in DEV_MODE) once Redis is ready."""
    shipped = bool(getattr(config, "SWG_LICENSE_ACTIVATE_SHIPPED", False))
    if not config.SWG_LICENSE_AUTO_ACTIVATE and not shipped:
        return

    token = (config.SWG_LICENSE_KEY or "").strip()
    # Self-mint only with AUTO_ACTIVATE in DEV_MODE; the shipped-token switch never mints.
    if not token and config.DEV_MODE and config.SWG_LICENSE_AUTO_ACTIVATE:
        token = mint_dev_license_token() or ""
    if not token:
        return

    try:
        mgr = LicenseManager()
        ctx = await mgr.activate(token)
    except REDIS_OUTAGE_ERRORS:
        # The licence store is Redis. Let the outage through: the sidecar's start-up runs this again
        # once Redis answers (redis_startup). Swallowed here, the box stayed unlicensed until a restart.
        raise
    except Exception:
        logger.exception("License auto-activation failed")
        return

    if ctx.status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE):
        logger.info(
            "License active lic_id=%s features=%s",
            ctx.payload.lic_id if ctx.payload else "?",
            ctx.payload.enabled_features if ctx.payload else [],
        )
    else:
        logger.warning("License auto-activation rejected: %s %s", ctx.status.value, ctx.message)
