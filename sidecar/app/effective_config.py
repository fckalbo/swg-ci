"""GET /admin/effective-config (Phase 4 / X4) — single answer for honesty doctor."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from . import config
from .auth import Identity, require_role
from .sidecar_role import current_role

router = APIRouter(prefix="/admin", tags=["effective-config"])


def _ff_flags() -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in dir(config):
        if name.startswith("FF_") and name.isupper():
            out[name] = bool(getattr(config, name))
    return dict(sorted(out.items()))


async def _runtime_overrides(principal: Identity) -> dict[str, Any]:
    """Switches the Admin UI changes at runtime (Redis / Mongo), which win over process env.

    Each section is best-effort: a store outage shows ``{"error": ...}`` instead of failing the page.
    """
    from .licensing.clock_guard import clock_state
    from .m3 import casb_mode
    from .mail import client as mail_client
    from .scan import runtime as scan_runtime

    async def _safe(fn):
        try:
            return await fn()
        except Exception as exc:  # noqa: BLE001 - diagnostics page, report and continue
            return {"error": type(exc).__name__}

    tenant = getattr(principal, "tenant_id", "") or "default"
    return {
        "file_scanning": await _safe(scan_runtime.effective),
        "casb_mode": await _safe(lambda: casb_mode.get_setting(tenant)),
        "mail_engine": {"enabled": mail_client.enabled(), "url_set": bool(mail_client.engine_url())},
        "licence_clock": await _safe(clock_state),
    }


_EDITION_NAMES = {"lite": "Amastan Lite", "community": "Amastan Community"}


@router.get("/edition")
async def edition(principal: Identity = Depends(require_role("auditor"))):
    """Which edition this appliance is and which modules it has.

    The Admin UI hides the pages of modules that are off (a Lite admin must not see
    DLP, mail or cloud-app pages that do not exist on the box). Same access rule as
    ``/admin/license/status``.

    ``modules_available``: modules this edition can turn on but may have off (ai_guard: Community only).

    ``dlp_evidence``: whether DLP keeps a copy of leaked content (MinIO evidence store). False on
    R1 Community (founder decision D4): DLP is detect and alert only, so the UI hides evidence.
    """
    from .dlp.evidence_store import evidence_store_configured
    from .licensing.entitlements import effective_max_users
    from .licensing.manager import LicenseManager
    from .modules import effective_modules_snapshot
    from .modules.registry_loader import current_pack

    snap = await effective_modules_snapshot()
    pack = current_pack() or ""
    ctx = await LicenseManager().get_context()
    modules = {
        mod_id: (st or {}).get("state") in ("on", "preview")
        for mod_id, st in (snap.get("modules") or {}).items()
        if not mod_id.startswith("_")
    }
    return {
        "edition": pack if pack in _EDITION_NAMES else "other",
        "name": _EDITION_NAMES.get(pack, "Amastan"),
        "layout": snap.get("layout"),
        "registry_state": snap.get("registry_state", "ok"),
        "max_users": effective_max_users(ctx),
        "modules": modules,
        # A module the edition can have but that is off now (shown as "off", not "not included").
        "modules_available": {"ai_guard": pack == "community"},
        "dlp_evidence": evidence_store_configured(),
        # W9-6: the age of the probe behind modules.obs_full while "Use my monitoring" is on, else None.
        "own_monitoring_probe": snap.get("own_monitoring_probe"),
    }


@router.get("/effective-config")
async def effective_config(principal: Identity = Depends(require_role("auditor"))):
    """Resolved feature flags, licence overlay sources, and this process role."""
    from .licensing.manager import LicenseManager

    mgr = LicenseManager()
    ctx = await mgr.get_context()
    payload = ctx.payload
    licence: dict[str, Any] = {
        "status": ctx.status.value if hasattr(ctx.status, "value") else str(ctx.status),
        "message": ctx.message,
        "source": "redis_active_token",
    }
    if payload is not None:
        licence.update(
            {
                "lic_id": payload.lic_id,
                "pack_type": payload.pack_type,
                "max_users": payload.max_users,
                "enabled_features": list(payload.enabled_features or []),
                "deployment_id": payload.deployment_id,
                "jti": payload.jti,
            }
        )
    from .modules import effective_modules_snapshot

    modules_payload = await effective_modules_snapshot()
    return {
        "layout": modules_payload["layout"],
        "registry_state": modules_payload.get("registry_state", "ok"),
        "modules": modules_payload["modules"],
        "sidecar_role": current_role(),
        "runtime_overrides": await _runtime_overrides(principal),
        "feature_flags": _ff_flags(),
        "feature_flags_source": "process_env",
        "sku": {
            "swg_sku": getattr(config, "SWG_SKU", ""),
            "swg_pack_type": getattr(config, "SWG_PACK_TYPE", ""),
            "swg_max_users_env": getattr(config, "SWG_MAX_USERS", None),
            "source": "sku_overlay_env",
        },
        "licence": licence,
        "licence_pubkey_path": config.SWG_LICENSE_PUBLIC_KEY_PATH,
        "licence_revoked_path": getattr(config, "SWG_LICENSE_REVOKED_PATH", ""),
        "sealed_image": bool(getattr(config, "SWG_SEALED_IMAGE", False)),
        "planes": {
            "mgmt_ip_env": getattr(config, "SWG_MGMT_IP", None)
            if hasattr(config, "SWG_MGMT_IP")
            else None,
            "data_ip_env": getattr(config, "SWG_DATA_IP", None)
            if hasattr(config, "SWG_DATA_IP")
            else None,
            "data_plane_port": config.SIDECAR_DATA_PLANE_PORT,
            "pilot_tls_port": config.SIDECAR_PILOT_TLS_PORT,
            "pilot_http_strict": bool(config.PILOT_HTTP_STRICT),
        },
    }
