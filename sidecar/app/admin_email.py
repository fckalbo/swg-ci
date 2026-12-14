"""Admin API: email filtering ingester configuration."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from redis.exceptions import RedisError

from . import database
from .admin_audit_chain import append_admin_audit_entry
from .auth import Identity, require_role
from .models.email_config import EmailConfigPutRequest, EmailConfigResponse

logger = logging.getLogger(__name__)

router = APIRouter()

EMAIL_CONFIG_REDIS_KEY = "swg:email_config"
EMAIL_CONFIG_UPDATED_KEY = "swg:email_config_updated_at"
EMAIL_BYPASS_STATUS_KEY = "swg:email:bypass_status"

DEFAULT_EMAIL_CONFIG = {
    "journal_host": "",
    "journal_port": 2525,
    "watch_dir": "/data/eml-inbox",
    "quarantine_dir": "/var/lib/ai-swg/quarantine",
    "smtp_enabled": False,
    "m365_tenant_id": "",
    "m365_endpoint": "https://graph.microsoft.com",
    "google_tenant_id": "",
    "google_endpoint": "https://www.googleapis.com",
}


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _default_email_config_response() -> EmailConfigResponse:
    return EmailConfigResponse(**DEFAULT_EMAIL_CONFIG, updated_at=None)


async def _read_email_config() -> EmailConfigResponse:
    raw = await database.redis_client.get(EMAIL_CONFIG_REDIS_KEY)
    updated = await database.redis_client.get(EMAIL_CONFIG_UPDATED_KEY)
    if not raw:
        return _default_email_config_response()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("Invalid JSON in %s — returning defaults", EMAIL_CONFIG_REDIS_KEY)
        return _default_email_config_response()
    if not isinstance(data, dict):
        return _default_email_config_response()
    try:
        body = EmailConfigPutRequest.model_validate(data)
    except ValueError as exc:
        logger.warning("Stored email config invalid: %s", exc)
        return _default_email_config_response()
    return EmailConfigResponse(**body.model_dump(), updated_at=updated)


@router.get("/admin/email/config", response_model=EmailConfigResponse)
async def email_config_get(
    principal: Identity = Depends(require_role("superadmin")),
) -> EmailConfigResponse:
    """Read operator email ingester configuration from Redis."""
    return await _read_email_config()


@router.get("/admin/email/status")
async def email_status_get(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, object]:
    """Runtime email ingester status (bypass window during classify outages)."""
    bypass: dict[str, object] | None = None
    try:
        raw = await database.redis_client.get(EMAIL_BYPASS_STATUS_KEY)
        if raw:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                bypass = parsed
    except Exception:
        logger.warning("Failed to read email bypass status", exc_info=True)
    return {"bypass": bypass}


@router.put("/admin/email/config")
async def email_config_put(
    req: EmailConfigPutRequest,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Persist email ingester configuration to Redis."""
    payload = req.model_dump(mode="json")
    now = datetime.now(timezone.utc).isoformat()
    try:
        await database.redis_client.set(EMAIL_CONFIG_REDIS_KEY, json.dumps(payload))
        await database.redis_client.set(EMAIL_CONFIG_UPDATED_KEY, now)
    except RedisError as exc:
        logger.exception("Email config PUT failed (Redis): %s", exc)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Redis unavailable") from exc

    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="email_config_put",
        details={
            "journal_host": req.journal_host,
            "journal_port": req.journal_port,
            "watch_dir": req.watch_dir,
            "quarantine_dir": req.quarantine_dir,
            "smtp_enabled": req.smtp_enabled,
        },
    )

    return {
        "status": "saved",
        **payload,
        "updated_at": now,
    }
