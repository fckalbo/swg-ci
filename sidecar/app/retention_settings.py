"""W4-H: console retention settings for existing stores only.

Reads/writes Redis overlay ``swg:retention_settings`` and updates in-process
``config`` knobs the janitor / TTL paths already use. Backups have no product
retention knob — reported as not configured. Never claims deletion that does
not happen.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from . import config, database
from .auth import Identity
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/settings", tags=["retention-settings"])

_REDIS_KEY = "swg:retention_settings"

HONESTY = (
    "Activity retention is applied by the traffic janitor on its next run. "
    "Logs and evidence TTL indexes use these day counts at index ensure "
    "(typically after restart). Backups have no automatic deletion setting. "
    "Changing a value does not claim past rows were already deleted."
)

# id → (config attr, env/setting name, label)
_STORES = (
    ("activity", "TRAFFIC_RETENTION_DAYS", "TRAFFIC_RETENTION_DAYS", "Activity"),
    ("logs", "ADMIN_AUTH_LOG_RETENTION_DAYS", "ADMIN_AUTH_LOG_RETENTION_DAYS", "Logs (admin auth)"),
    ("evidence", "DLP_EVIDENCE_RETENTION_DAYS", "DLP_EVIDENCE_RETENTION_DAYS", "Evidence"),
)


class RetentionPutBody(BaseModel):
    activity: int | None = Field(default=None, ge=1, le=3650)
    logs: int | None = Field(default=None, ge=1, le=3650)
    evidence: int | None = Field(default=None, ge=1, le=3650)


async def _load_overlay() -> dict[str, int]:
    if database.redis_client is None:
        return {}
    try:
        raw = await database.redis_client.get(_REDIS_KEY)
    except Exception:
        return {}
    if not raw:
        return {}
    try:
        data = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "ignore"))
    except Exception:
        return {}
    out: dict[str, int] = {}
    if isinstance(data, dict):
        for k, v in data.items():
            try:
                out[str(k)] = max(1, int(v))
            except (TypeError, ValueError):
                continue
    return out


async def _save_overlay(data: dict[str, int]) -> None:
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    await database.redis_client.set(_REDIS_KEY, json.dumps(data, sort_keys=True))


def _apply_to_config(store_id: str, days: int) -> None:
    for sid, attr, _setting, _label in _STORES:
        if sid == store_id:
            setattr(config, attr, int(days))
            return


def _current_days(store_id: str, overlay: dict[str, int]) -> int | None:
    if store_id in overlay:
        return int(overlay[store_id])
    for sid, attr, _setting, _label in _STORES:
        if sid == store_id:
            return int(getattr(config, attr))
    return None


def _stores_payload(overlay: dict[str, int]) -> list[dict[str, Any]]:
    stores: list[dict[str, Any]] = []
    for sid, _attr, setting, label in _STORES:
        days = _current_days(sid, overlay)
        stores.append(
            {
                "id": sid,
                "label": label,
                "setting": setting,
                "days": days,
                "configured": True,
                "status": f"{days} days",
            }
        )
    stores.append(
        {
            "id": "backups",
            "label": "Backups",
            "setting": None,
            "days": None,
            "configured": False,
            "status": "not configured",
        }
    )
    return stores


@router.get("/retention")
async def get_retention(principal: Identity = Depends(require_role("admin"))):
    _ = principal
    overlay = await _load_overlay()
    return {"stores": _stores_payload(overlay), "honesty": HONESTY}


@router.put("/retention")
async def put_retention(
    body: RetentionPutBody,
    principal: Identity = Depends(require_role("admin")),
):
    _ = principal
    overlay = await _load_overlay()
    updates = {
        "activity": body.activity,
        "logs": body.logs,
        "evidence": body.evidence,
    }
    for sid, days in updates.items():
        if days is None:
            continue
        overlay[sid] = int(days)
        _apply_to_config(sid, int(days))
    try:
        await _save_overlay(overlay)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"stores": _stores_payload(overlay), "honesty": HONESTY}
