"""FastAPI dependencies for enterprise feature gating."""

from __future__ import annotations

import logging
from typing import Callable

from fastapi import Depends, HTTPException, status

from .. import config
from ..channel import normalize_channel
from .entitlements import effective_enabled_features
from .schema import Feature, LicenseContext, LicenseStatus
from .store import resolve_license_context

logger = logging.getLogger(__name__)

_LICENSE_ENFORCE_OFF_LOGGED = False


def log_license_enforce_off_once() -> None:
    """Log once at startup when ``SWG_LICENSE_ENFORCE`` is off (lab bypass; no behaviour change)."""
    global _LICENSE_ENFORCE_OFF_LOGGED
    if _LICENSE_ENFORCE_OFF_LOGGED:
        return
    if not config.SWG_LICENSE_ENFORCE:
        _LICENSE_ENFORCE_OFF_LOGGED = True
        logger.warning(
            "SWG_LICENSE_ENFORCE is off; feature entitlement gates are open (lab bypass)"
        )
        return
    _LICENSE_ENFORCE_OFF_LOGGED = True


async def get_license_context(*, force_refresh: bool = False) -> LicenseContext:
    return await resolve_license_context(force_refresh=force_refresh)


def _licensing_fault_http(
    status_code: int,
    ctx: LicenseContext,
    feature: Feature | None = None,
    *,
    include_license_page: bool = False,
) -> HTTPException:
    detail: dict[str, object] = {
        "code": ctx.status.value,
        "message": ctx.message or ctx.status.value,
    }
    if ctx.payload is not None:
        detail["lic_id"] = ctx.payload.lic_id
        detail["expires_at"] = ctx.payload.expires_at
    if feature is not None:
        detail["required_feature"] = feature.value
    if include_license_page:
        from urllib.parse import urlparse

        from .. import config
        from ..classifier_io import build_license_fault_page_html

        gateway_id = (urlparse(config.APPEAL_BASE_URL).hostname or "").strip() or None
        detail["fault_type"] = "license"
        detail["license_html"] = build_license_fault_page_html(
            code=ctx.status.value,
            message=str(detail["message"]),
            required_feature=feature.value if feature else None,
            gateway_id=gateway_id,
        )
    return HTTPException(status_code=status_code, detail=detail)


async def enforce_pilot_license(*, heartbeat: bool = False) -> LicenseContext:
    """Gate pilot enroll/heartbeat when data-plane license enforcement is enabled."""
    if not config.SWG_LICENSE_ENFORCE_DATA_PLANE:
        return await resolve_license_context()

    ctx = await resolve_license_context()
    if ctx.status == LicenseStatus.INVALID:
        raise _licensing_fault_http(status.HTTP_403_FORBIDDEN, ctx)
    if ctx.status in (LicenseStatus.MISSING, LicenseStatus.EXPIRED) or not ctx.is_valid:
        code = status.HTTP_403_FORBIDDEN if heartbeat else status.HTTP_402_PAYMENT_REQUIRED
        raise _licensing_fault_http(code, ctx)
    return ctx


async def enforce_classify_license(*, channel: str) -> None:
    """Gate POST /classify: optional base license + ``EMAIL_FILTERING`` for email channel."""
    ch = normalize_channel(channel)
    needs_ctx = config.SWG_LICENSE_ENFORCE_DATA_PLANE or (
        ch == "email" and config.SWG_LICENSE_ENFORCE
    )
    if not needs_ctx:
        return

    ctx = await resolve_license_context()

    if config.SWG_LICENSE_ENFORCE_DATA_PLANE:
        if ctx.status == LicenseStatus.MISSING:
            raise _licensing_fault_http(
                status.HTTP_402_PAYMENT_REQUIRED, ctx, include_license_page=True
            )
        if ctx.status in (LicenseStatus.EXPIRED, LicenseStatus.UNVERIFIED):
            raise _licensing_fault_http(
                status.HTTP_402_PAYMENT_REQUIRED, ctx, include_license_page=True
            )
        if ctx.status == LicenseStatus.INVALID:
            raise _licensing_fault_http(
                status.HTTP_403_FORBIDDEN, ctx, include_license_page=True
            )

    if ch == "email" and config.SWG_LICENSE_ENFORCE:
        feature = Feature.EMAIL_FILTERING
        if ctx.status == LicenseStatus.MISSING:
            raise _licensing_fault_http(
                status.HTTP_402_PAYMENT_REQUIRED, ctx, feature, include_license_page=True
            )
        if ctx.status == LicenseStatus.EXPIRED:
            raise _licensing_fault_http(
                status.HTTP_402_PAYMENT_REQUIRED, ctx, feature, include_license_page=True
            )
        if ctx.status == LicenseStatus.INVALID:
            raise _licensing_fault_http(
                status.HTTP_403_FORBIDDEN, ctx, feature, include_license_page=True
            )
        if not ctx.is_valid:
            raise _licensing_fault_http(
                status.HTTP_402_PAYMENT_REQUIRED, ctx, feature, include_license_page=True
            )
        if not ctx.has_feature(feature):
            raise _licensing_fault_http(
                status.HTTP_403_FORBIDDEN, ctx, feature, include_license_page=True
            )


def feature_entitled(ctx: LicenseContext, feature: Feature) -> bool:
    """The one entitlement decision for ``feature``: what the console offers, the box enforces.

    Called by ``require_feature`` (admin routes) and by the edge snapshot builder (W2-PF28 /
    N23), so a box whose edition includes a feature (Community Lite includes website
    categories, no licence payload needed) both offers and enforces it, and an edition without
    it does neither. With ``SWG_LICENSE_ENFORCE`` off the routes are open, so enforcement follows.
    """
    if not config.SWG_LICENSE_ENFORCE:
        return True
    return feature.value in effective_enabled_features(ctx)


def require_feature(feature: Feature) -> Callable:
    """Depends factory: the edition's effective features must include ``feature``."""

    async def _checker(ctx: LicenseContext = Depends(get_license_context)) -> LicenseContext:
        if feature_entitled(ctx, feature):
            return ctx

        if ctx.status == LicenseStatus.INVALID:
            raise _licensing_fault_http(status.HTTP_403_FORBIDDEN, ctx, feature)
        if ctx.status in (LicenseStatus.MISSING, LicenseStatus.EXPIRED):
            raise _licensing_fault_http(status.HTTP_402_PAYMENT_REQUIRED, ctx, feature)
        if not ctx.is_valid:
            raise _licensing_fault_http(status.HTTP_402_PAYMENT_REQUIRED, ctx, feature)
        raise _licensing_fault_http(status.HTTP_403_FORBIDDEN, ctx, feature)

    return _checker
