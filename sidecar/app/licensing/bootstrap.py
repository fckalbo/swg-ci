"""Startup license activation from SWG_LICENSE_KEY or DEV_MODE auto-mint."""

from __future__ import annotations

import logging
import time
from pathlib import Path

from .. import config
from ..redis_call import REDIS_OUTAGE_ERRORS
from . import store as license_store
from .entitlements import FREE_PACKS, normalize_pack_type
from .manager import LicenseManager
from .schema import LicenseStatus
from .verify import issue_license_token_for_tests, parse_license_token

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
    "endpoint_activity",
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


def _claimed_pack(token: str) -> str | None:
    """Pack type a token claims, read WITHOUT trusting it (None = not a licence token at all).

    Used only to decide whether start-up may replace the stored licence; whether the stored
    licence is valid is still decided by the full check (signature, dates, binding).
    """
    try:
        _header, claims, _sig = parse_license_token(token)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims, dict):
        return None
    return normalize_pack_type(str(claims.get("pack_type") or ""))


async def _stored_licence_wins(start_token: str) -> bool:
    """OPS-05: keep a licence the admin activated instead of re-installing the start-up token.

    The start-up token (the shipped Community token) is installed only when no licence is stored,
    when the same token is stored, or when the stored one is a free (Community) pack, e.g. an older
    shipped token that an image update renews. Any other stored licence (paid) wins whatever its
    state: when it is expired or invalid the box says so; it does not fall back to Community in
    silence.
    """
    stored = await license_store._load_token_from_redis() or license_store._read_token_file()
    if not stored or stored.strip() == start_token.strip():
        return False
    pack = _claimed_pack(stored)
    if pack is None or pack in FREE_PACKS:
        return False
    ctx = await license_store.resolve_license_context(force_refresh=True)
    # Round 2: a stored licence that is not valid is "held" while the box runs on the shipped pack.
    held = getattr(ctx, "held_status", None)
    status = held or ctx.status
    stored_payload = ctx.held_payload if held else ctx.payload
    lic_id = stored_payload.lic_id if stored_payload else "?"
    if status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE):
        logger.info("Stored licence lic_id=%s (%s) kept; start-up licence not applied", lic_id, pack or "?")
    else:
        logger.warning(
            "Stored licence lic_id=%s (%s) is %s (%s); kept so System › Settings › Licence and billing shows it. %s",
            lic_id,
            pack or "?",
            status.value,
            ctx.held_message if held else ctx.message,
            "Running with the shipped Community pack until a valid licence is activated."
            if held
            else "No shipped Community licence to fall back on: activate a valid licence.",
        )
    return True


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
        if await _stored_licence_wins(token):
            return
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
