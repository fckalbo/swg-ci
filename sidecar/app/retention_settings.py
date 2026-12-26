"""W4-H: console retention settings for existing stores only.

The saved values live in the Redis overlay ``swg:retention_settings``. BE-02 (broken hunt
2026-12-21): the overlay used to be applied only with ``setattr(config, ...)`` in the one gunicorn
process that answered the PUT, so the traffic janitor, the sign-in log TTL index and the DLP
evidence lifecycle kept the install values. Now ``config`` keeps the install values (env) and
every reader takes the effective value (overlay over install value) at use time:

- Activity: the traffic janitor reads it before each run, and deletes nothing when it cannot
  read it. Reports and the Activity range limit read it per request.
- Logs (admin sign-in): the TTL index is moved with ``collMod`` on save, at every start and
  before each janitor run. The page shows the value the index actually holds.
- Evidence: the MinIO bucket expiry rule is set from it on the next evidence write.
- Endpoint activity (W7 AS-2): default 30, range 7–90, superadmin only, one trail row per change.
  The ``endpoint_activity`` TTL index is moved with ``collMod`` on save and at every start; the
  answer says how many rows are older than the new value (the TTL removes them within a minute).
  Readers clamp a saved value to 7–90; the PCs get it in the desired state.

Backups have no product retention knob — reported as not configured. Never claims deletion that
does not happen.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import config, database
from .auth import Identity
from .rbac import principal_has_required_role, require_role
from .redis_call import REDIS_OUTAGE_ERRORS

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/settings", tags=["retention-settings"])

_REDIS_KEY = "swg:retention_settings"
_DAY = 86400
_AUTH_LOG = "admin_auth_log"
_AUTH_LOG_TTL_KEY = [("timestamp", -1)]
_AUTH_LOG_TTL_NAME = "timestamp_1"

HONESTY = (
    "Activity retention is read by the traffic janitor before each daily run. "
    "The admin sign-in log expiry index is updated when you save (and checked at every start). "
    "The evidence bucket expiry rule is set on the next evidence write (retried by the janitor); "
    "when it cannot be set, this page says so. "
    "Endpoint activity rows expire with their index, updated when you save (and at every start). "
    "Backups have no automatic deletion setting. "
    "Changing a value does not claim past rows were already deleted."
)

# id → (config attr holding the install value, env/setting name, label)
_STORES = (
    ("activity", "TRAFFIC_RETENTION_DAYS", "TRAFFIC_RETENTION_DAYS", "Activity"),
    ("logs", "ADMIN_AUTH_LOG_RETENTION_DAYS", "ADMIN_AUTH_LOG_RETENTION_DAYS", "Logs (admin auth)"),
    ("evidence", "DLP_EVIDENCE_RETENTION_DAYS", "DLP_EVIDENCE_RETENTION_DAYS", "Evidence"),
    # W7 AS-2: set in the console only (no install value): default 30, range 7–90 (founder D14).
    ("endpoint_activity", None, None, "Endpoint activity"),
)
ENDPOINT_ACTIVITY = "endpoint_activity"
ENDPOINT_ACTIVITY_RETENTION_ACTION = "endpoint_activity.retention"
ENDPOINT_ACTIVITY_DEFAULT_DAYS = 30
ENDPOINT_ACTIVITY_MIN_DAYS = 7
ENDPOINT_ACTIVITY_MAX_DAYS = 90
_STORE_IDS = frozenset(sid for sid, *_rest in _STORES)


class RetentionOverlayUnreadable(RuntimeError):
    """The saved retention values could not be read (Redis down or a bad stored value)."""


class RetentionPutBody(BaseModel):
    activity: int | None = Field(default=None, ge=1, le=3650)
    logs: int | None = Field(default=None, ge=1, le=3650)
    evidence: int | None = Field(default=None, ge=1, le=3650)
    endpoint_activity: int | None = Field(
        default=None, ge=ENDPOINT_ACTIVITY_MIN_DAYS, le=ENDPOINT_ACTIVITY_MAX_DAYS
    )


def _clamp_endpoint_activity(days: int) -> int:
    return max(ENDPOINT_ACTIVITY_MIN_DAYS, min(ENDPOINT_ACTIVITY_MAX_DAYS, int(days)))


def install_days(store_id: str) -> int:
    """The install (env) value of a store, read from ``config`` now."""
    if store_id == ENDPOINT_ACTIVITY:
        return ENDPOINT_ACTIVITY_DEFAULT_DAYS
    if store_id == "evidence":
        from .dlp.evidence_store import evidence_retention_days

        return evidence_retention_days()  # 0 = no expiry rule
    for sid, attr, _setting, _label in _STORES:
        if sid == store_id:
            return max(1, int(getattr(config, attr)))
    raise KeyError(store_id)


_MIN_DAYS = 1
_MAX_DAYS = 3650  # same bounds as RetentionPutBody


async def _read_raw_overlay() -> dict[str, Any]:
    """The stored overlay object as saved. Missing key: ``{}``.

    Redis outage errors propagate as they are (start-up defers on them); anything else that
    makes the stored value unusable raises ``RetentionOverlayUnreadable``.
    """
    if database.redis_client is None:
        raise RetentionOverlayUnreadable("redis_unavailable")
    try:
        raw = await database.redis_client.get(_REDIS_KEY)
    except REDIS_OUTAGE_ERRORS:
        raise
    except Exception as exc:
        raise RetentionOverlayUnreadable(f"{type(exc).__name__}: {exc}") from exc
    if not raw:
        return {}
    try:
        data = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise RetentionOverlayUnreadable(f"{_REDIS_KEY} is not JSON") from exc
    if not isinstance(data, dict):
        raise RetentionOverlayUnreadable(f"{_REDIS_KEY} is not an object")
    return data


def _split_overlay(data: dict[str, Any]) -> tuple[dict[str, int], dict[str, Any]]:
    """``(valid, invalid)`` per store: a day count is an int in 1–3650 (not a bool)."""
    valid: dict[str, int] = {}
    invalid: dict[str, Any] = {}
    for k, v in data.items():
        sid = str(k)
        if sid not in _STORE_IDS:
            continue
        if isinstance(v, bool) or not isinstance(v, int) or not (_MIN_DAYS <= v <= _MAX_DAYS):
            invalid[sid] = v
        else:
            valid[sid] = int(v)
    return valid, invalid


async def read_overlay() -> dict[str, int]:
    """The saved values. Missing key: ``{}``. Raises when they cannot be read or one is invalid."""
    valid, invalid = _split_overlay(await _read_raw_overlay())
    if invalid:
        sid = sorted(invalid)[0]
        raise RetentionOverlayUnreadable(f"{_REDIS_KEY}.{sid} is not a day count ({_MIN_DAYS}-{_MAX_DAYS})")
    return valid


async def effective_days(store_id: str) -> int:
    """Saved value over install value, read now.

    Raises when the saved values cannot be read or this store's saved value is invalid (out of
    1–3650 or not a number): a reader that deletes then deletes nothing.
    """
    valid, invalid = _split_overlay(await _read_raw_overlay())
    if store_id in invalid:
        raise RetentionOverlayUnreadable(
            f"{_REDIS_KEY}.{store_id} is not a day count ({_MIN_DAYS}-{_MAX_DAYS})"
        )
    if store_id in valid:
        return int(valid[store_id])
    return install_days(store_id)


async def activity_days_for_reads() -> int:
    """Activity days for read-only limits (report periods, Activity range).

    Unreadable overlay: the install value, logged. Nothing is deleted on this path; the janitor
    itself never falls back.
    """
    try:
        return max(1, await effective_days("activity"))
    except Exception as exc:  # noqa: BLE001 - read-only limit, never a deletion
        logger.warning("Retention overlay unreadable (%s); using install Activity days", type(exc).__name__)
        return install_days("activity")


def _auth_log_collection():
    coll = database.mongo_collection
    if coll is None:
        return None
    return coll.database[_AUTH_LOG]


async def auth_log_ttl_days_in_force() -> int | None:
    """Days the ``admin_auth_log`` TTL index holds now, or None when it cannot be read / is absent."""
    coll = _auth_log_collection()
    if coll is None:
        return None
    try:
        key = dict(_AUTH_LOG_TTL_KEY)
        async for idx in coll.list_indexes():
            if dict(idx.get("key") or {}) == key and "expireAfterSeconds" in idx:
                return int(idx["expireAfterSeconds"]) // _DAY
    except Exception:  # noqa: BLE001
        logger.warning("Could not read the %s TTL index", _AUTH_LOG, exc_info=True)
    return None


async def apply_auth_log_ttl(days: int) -> None:
    """Move the ``admin_auth_log`` TTL index to ``days`` (collMod; created when missing). Raises on failure."""
    coll = _auth_log_collection()
    if coll is None:
        raise RuntimeError("mongo_unavailable")
    await database.ensure_ttl_index(
        coll,
        keys=_AUTH_LOG_TTL_KEY,
        expire_after_seconds=int(days) * _DAY,
        name=_AUTH_LOG_TTL_NAME,
    )


async def reconcile_auth_log_ttl() -> bool:
    """Set the sign-in log TTL index to the effective value. False (logged) when that cannot be done."""
    try:
        days = await effective_days("logs")
    except Exception as exc:  # noqa: BLE001
        logger.warning("Retention overlay unreadable (%s); sign-in log expiry index left as it is", exc)
        return False
    try:
        await apply_auth_log_ttl(days)
        return True
    except Exception:  # noqa: BLE001
        logger.warning("Could not set the sign-in log expiry index to %s days", days, exc_info=True)
        return False


async def apply_retention_overlay_at_start() -> None:
    """Start-up step (via ``RedisStartup``): put the saved sign-in log value on its TTL index.

    A Redis outage propagates so the step waits for Redis; any other problem is logged and the
    index is left as it is (never reset to the install value over a saved one).

    W7 AS-2: the endpoint activity store first (install flag 0 deletes its rows, then its TTL index
    follows the saved value; ``endpoint_activity.off_paths.at_start``).
    """
    from .endpoint_activity import off_paths

    await off_paths.at_start()
    try:
        days = await effective_days("logs")
    except RetentionOverlayUnreadable as exc:
        logger.error("Retention overlay unreadable at start (%s); sign-in log expiry index left as it is", exc)
        return
    try:
        await apply_auth_log_ttl(days)
    except Exception:  # noqa: BLE001
        logger.warning("Could not set the sign-in log expiry index to %s days at start", days, exc_info=True)


async def _save_overlay(data: dict[str, Any]) -> None:
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    await database.redis_client.set(_REDIS_KEY, json.dumps(data, sort_keys=True))


async def _evidence_row(days: int) -> tuple[int | None, str]:
    """``(in_force_days, status)`` for evidence: what the bucket rule actually holds (round 2)."""
    from .dlp.evidence_store import evidence_store_configured, lifecycle_status

    if not evidence_store_configured():
        return None, f"{days} days saved (evidence store not configured: no evidence is kept)"
    if days <= 0:
        return None, "no expiry rule"
    rec = await lifecycle_status()
    if rec is None:
        return None, f"{days} days saved; evidence expiry not set yet (set on the next evidence write)"
    if rec.get("unreadable"):
        return None, f"{days} days saved; the evidence expiry state could not be read"
    if not rec.get("ok"):
        return None, f"Evidence expiry not applied: {rec.get('reason') or 'unknown error'}"
    held = rec.get("days")
    if held != days:
        return held, (
            f"{days} days saved; the evidence bucket rule still holds {held} days "
            "(updated on the next evidence write or janitor run)"
        )
    return days, f"{days} days"


async def _endpoint_activity_row(saved: int) -> tuple[int | None, str]:
    """``(in_force_days, status)``: what the ``endpoint_activity`` TTL index holds now."""
    from .endpoint_activity import store as activity_store

    days = _clamp_endpoint_activity(saved)
    status = f"{days} days" if days == saved else f"{saved} days saved; {days} days applied (allowed 7-90)"
    held = await activity_store.ttl_days_in_force()
    if held is None:
        return None, f"{status}; the endpoint activity expiry index could not be read"
    if held != days:
        return held, f"{status}; the expiry index still holds {held} days (retried at the next start)"
    return held, status


async def _keep_endpoint_activity_row(
    days: int, request: Request | None, principal: Identity, previous: int | None
) -> tuple[int | None, dict[str, Any]]:
    """Superadmin, interactive session. ``(rows older than days, the kept trail row)``.

    W7 AS-2 review P3 (CTO ruling): never a trail row for an unsaved change, never an untrailed saved
    change. The row is kept on the box (the endpoint activity late-row file) before the save, written
    to the trail after it (``_trail_endpoint_activity_row``) and cancelled when the save fails. No
    kept row, no change: 503 before anything is saved."""
    from .api_tokens import require_interactive_session
    from .endpoint_activity import store as activity_store
    from .endpoint_activity import trail
    from .http_client_ip import client_ip_for_rate_limit

    if not principal_has_required_role(principal, "superadmin"):
        raise HTTPException(status_code=403, detail="Only a superadmin can change the Endpoint activity retention.")
    require_interactive_session(principal)
    older = await activity_store.count_older_than(days)
    await trail.flush_quietly()  # rows kept earlier go first, so the trail keeps the order of changes
    now = datetime.now(timezone.utc)
    row: dict[str, Any] = {
        "id": uuid.uuid4().hex,
        "at": f"{now:%Y-%m-%dT%H:%M:%S}.{now.microsecond // 1000:03d}Z",
        "user_id": str(principal.user_id or "unknown"),
        "tenant_id": (principal.tenant_id or "global").strip() or "global",
        "action": ENDPOINT_ACTIVITY_RETENTION_ACTION,
        "details": {
            "days": int(days),
            "previous_days": previous,
            "rows_older": older,
            "source_ip": client_ip_for_rate_limit(request) if request is not None else "unknown",
        },
    }
    try:
        await trail._keep(row)  # noqa: SLF001 - the late-row file's own writer (flock, fsync, 0600)
    except OSError as exc:
        logger.error("endpoint activity retention trail row cannot be kept; not saved: %s", type(exc).__name__)
        raise HTTPException(
            status_code=503, detail="The admin trail is unavailable; the retention was not changed."
        ) from exc
    return older, row


async def _trail_endpoint_activity_row(request: Request | None, row: dict[str, Any]) -> None:
    """After the save: the kept row goes to the trail now, or stays kept and is written late (the
    endpoint activity retry loop; "change recorded late" until then)."""
    from .admin_audit_chain import record_admin_change
    from .endpoint_activity import off_paths, trail

    if trail.pending_count() == 1:  # only this row is kept: nothing earlier has to go first
        details = {k: v for k, v in row["details"].items() if k != "source_ip"}
        try:
            await record_admin_change(
                request, user_id=row["user_id"], tenant_id=row["tenant_id"], action=row["action"], details=details
            )
        except Exception as exc:  # noqa: BLE001 - saved: the kept row is written late
            logger.warning("endpoint activity retention saved; trail row kept, written late: %s", type(exc).__name__)
        else:
            try:
                await trail._keep({"done": row["id"]})  # noqa: SLF001 - in the trail now: never written again
            except OSError as exc:  # written once more later (at least once, never zero times)
                logger.error("endpoint activity retention trail row not marked written: %s", type(exc).__name__)
            return
    else:
        logger.warning("endpoint activity retention saved; trail row kept after earlier late rows")
    off_paths.ensure_retry()


async def _cancel_endpoint_activity_row(row: dict[str, Any]) -> None:
    """The save failed: the kept row is never written (no trail row for a change that did not happen)."""
    from .endpoint_activity import trail

    await trail.cancel(row["id"])


async def apply_endpoint_activity_ttl(days: int) -> None:
    from .endpoint_activity import store as activity_store

    await activity_store.apply_ttl(_clamp_endpoint_activity(days))


async def _stores_payload(raw: dict[str, Any]) -> list[dict[str, Any]]:
    valid, invalid = _split_overlay(raw)
    stores: list[dict[str, Any]] = []
    for sid, _attr, setting, label in _STORES:
        if sid in invalid:
            stores.append(
                {
                    "id": sid,
                    "label": label,
                    "setting": setting,
                    "days": None,
                    "in_force_days": None,
                    "configured": True,
                    "status": (
                        f"Saved value {invalid[sid]!r} is invalid (allowed {_MIN_DAYS}-{_MAX_DAYS} days): "
                        "nothing is applied or deleted until a valid value is saved"
                    ),
                }
            )
            continue
        days = int(valid[sid]) if sid in valid else install_days(sid)
        in_force: int | None = days
        status = f"{days} days"
        if sid == "logs":
            in_force = await auth_log_ttl_days_in_force()
            if in_force is None:
                status = f"{days} days saved; the sign-in log expiry index could not be read"
            elif in_force != days:
                status = (
                    f"{days} days saved; the sign-in log expiry index still holds {in_force} days "
                    "(it is retried at the next start and janitor run)"
                )
        elif sid == "evidence":
            in_force, status = await _evidence_row(days)
        elif sid == ENDPOINT_ACTIVITY:
            in_force, status = await _endpoint_activity_row(days)
            days = _clamp_endpoint_activity(days)
        stores.append(
            {
                "id": sid,
                "label": label,
                "setting": setting,
                "days": days,
                "in_force_days": in_force,
                "configured": True,
                "status": status,
            }
        )
    stores.append(
        {
            "id": "backups",
            "label": "Backups",
            "setting": None,
            "days": None,
            "in_force_days": None,
            "configured": False,
            "status": "not configured",
        }
    )
    return stores


async def _overlay_or_503() -> dict[str, Any]:
    """The stored overlay as saved (invalid values kept, shown as invalid); 503 when unreadable."""
    try:
        return await _read_raw_overlay()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Retention overlay unreadable: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="The saved retention values cannot be read now (policy store unavailable); nothing was changed.",
        ) from exc


@router.get("/retention")
async def get_retention(principal: Identity = Depends(require_role("admin"))):
    _ = principal
    overlay = await _overlay_or_503()
    return {"stores": await _stores_payload(overlay), "honesty": HONESTY}


@router.put("/retention")
async def put_retention(
    body: RetentionPutBody,
    principal: Identity = Depends(require_role("admin")),
    request: Request = None,
):
    overlay = await _overlay_or_503()
    older: int | None = None
    kept: dict[str, Any] | None = None
    if body.endpoint_activity is not None:
        prev = overlay.get(ENDPOINT_ACTIVITY)
        previous = prev if isinstance(prev, int) and not isinstance(prev, bool) else install_days(ENDPOINT_ACTIVITY)
        older, kept = await _keep_endpoint_activity_row(int(body.endpoint_activity), request, principal, previous)
    updates = {
        "activity": body.activity,
        "logs": body.logs,
        "evidence": body.evidence,
        ENDPOINT_ACTIVITY: body.endpoint_activity,
    }
    for sid, days in updates.items():
        if days is None:
            continue
        overlay[sid] = int(days)
    try:
        await _save_overlay(overlay)  # other stores' saved values, valid or not, are kept as saved
    except Exception as exc:  # noqa: BLE001
        if kept is not None:
            await _cancel_endpoint_activity_row(kept)
        raise HTTPException(status_code=503, detail=f"retention not saved: {type(exc).__name__}") from exc
    if kept is not None:
        await _trail_endpoint_activity_row(request, kept)
    if body.logs is not None:
        # The page then reports the index value, so a failure here is shown, not hidden.
        try:
            await apply_auth_log_ttl(int(body.logs))
        except Exception:  # noqa: BLE001
            logger.warning("Sign-in log expiry index not updated to %s days", body.logs, exc_info=True)
    if body.endpoint_activity is not None:
        from .endpoint_activity import signals as activity_signals

        try:
            await apply_endpoint_activity_ttl(int(body.endpoint_activity))
        except Exception as exc:  # noqa: BLE001 - the row then shows the value the index still holds
            logger.warning("Endpoint activity expiry index not updated: %s", type(exc).__name__)
            await activity_signals.retention_drop_failed("index_not_moved")  # W7 rule 7: Service status, metric, bell
        else:
            await activity_signals.retention_drop_applied()
    stores = await _stores_payload(overlay)
    if body.endpoint_activity is not None:
        for row in stores:
            if row["id"] == ENDPOINT_ACTIVITY:
                row["rows_older"] = older
                if older:
                    row["status"] += f"; {older} older rows are deleted within a minute"
    return {"stores": stores, "honesty": HONESTY}
