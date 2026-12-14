"""Named-seat helpers: admin users + pilot endpoints vs license max_users.

Q5 (F-045): also count distinct data-plane sources seen in Activity over 30 days
(device, else user, else address). Warn at 100% and 120% of the pack; never block.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .. import database
from ..pilot import store as pilot_store
from .entitlements import effective_max_users
from .schema import COMMUNITY_MAX_USERS
from .store import resolve_license_context


class ProxySourceCountError(RuntimeError):
    """Activity store could not be counted for the Q5 seat meter."""


async def count_named_seats(*, tenant_id: str = "global") -> int:
    """Utilization meter used for the soft OSS/commercial seat cap."""
    active_users = 0
    active_endpoints = 0
    try:
        if database.admin_users_collection is not None:
            active_users = int(await database.admin_users_collection.count_documents({}))
    except Exception:
        active_users = 0
    try:
        active_endpoints = int(await pilot_store.count_active_endpoints(tenant_id=tenant_id))
    except Exception:
        active_endpoints = 0
    return active_users + active_endpoints


async def count_proxy_sources_30d(
    *,
    tenant_id: str = "global",
    now: datetime | None = None,
) -> int:
    """Distinct staff sources the gateway saw in the last 30 days (Activity rows).

    Identity preference per row: device_id, else user_id, else client_ip. Empty rows
    are skipped. Missing Mongo or aggregate failure raises ProxySourceCountError —
    callers must not coerce that to active=0 (looks under-cap).
    """
    coll = getattr(database, "mongo_collection", None)
    if coll is None:
        raise ProxySourceCountError("activity store unavailable")
    end = now or datetime.now(timezone.utc)
    if end.tzinfo is None:
        end = end.replace(tzinfo=timezone.utc)
    since = end - timedelta(days=30)
    match: dict[str, Any] = {"timestamp": {"$gte": since}}
    tid = (tenant_id or "").strip()
    if tid and tid not in ("global", "*"):
        match["tenant_id"] = tid
    pipeline = [
        {"$match": match},
        {
            "$project": {
                "source_key": {
                    "$cond": [
                        {
                            "$and": [
                                {"$ne": [{"$ifNull": ["$device_id", ""]}, ""]},
                                {"$ne": [{"$type": "$device_id"}, "missing"]},
                            ]
                        },
                        {"$concat": ["d:", {"$toString": "$device_id"}]},
                        {
                            "$cond": [
                                {
                                    "$and": [
                                        {"$ne": [{"$ifNull": ["$user_id", ""]}, ""]},
                                        {"$ne": [{"$type": "$user_id"}, "missing"]},
                                        {
                                            "$not": {
                                                "$regexMatch": {
                                                    "input": {"$toString": "$user_id"},
                                                    "regex": r"^service:",
                                                }
                                            }
                                        },
                                    ]
                                },
                                {"$concat": ["u:", {"$toString": "$user_id"}]},
                                {
                                    "$cond": [
                                        {
                                            "$and": [
                                                {"$ne": [{"$ifNull": ["$client_ip", ""]}, ""]},
                                                {"$ne": [{"$type": "$client_ip"}, "missing"]},
                                            ]
                                        },
                                        {"$concat": ["ip:", {"$toString": "$client_ip"}]},
                                        None,
                                    ]
                                },
                            ]
                        },
                    ]
                }
            }
        },
        {"$match": {"source_key": {"$ne": None}}},
        {"$group": {"_id": "$source_key"}},
    ]
    try:
        n = 0
        async for _ in coll.aggregate(pipeline):
            n += 1
        return n
    except ProxySourceCountError:
        raise
    except Exception as exc:
        raise ProxySourceCountError(str(exc) or "proxy source count failed") from exc


def _proxy_source_warnings(*, active: int, max_users: int) -> list[str]:
    if max_users <= 0:
        return []
    out: list[str] = []
    if active >= max_users:
        out.append("at_100")
    if active >= int(max_users * 1.2):
        out.append("at_120")
    return out


async def proxy_source_utilization(ctx: Any) -> dict[str, Any]:
    """Q5 meter: distinct 30-day sources vs pack max; warnings only (never blocks)."""
    max_users = effective_max_users(ctx) if ctx is not None else COMMUNITY_MAX_USERS
    try:
        active = await count_proxy_sources_30d(
            tenant_id=getattr(getattr(ctx, "payload", None), "tenant_id", None) or "global"
        )
    except ProxySourceCountError as exc:
        return {
            "active": None,
            "max": int(max_users),
            "window_days": 30,
            "warnings": [],
            "unavailable": True,
            "status": "unavailable",
            "detail": str(exc) or "unavailable",
        }
    return {
        "active": int(active),
        "max": int(max_users),
        "window_days": 30,
        "warnings": _proxy_source_warnings(active=int(active), max_users=int(max_users)),
        "unavailable": False,
        "status": "ok",
    }


async def assert_seat_available(*, tenant_id: str = "global") -> dict[str, Any]:
    """Raise PermissionError when named seats are at or over ``max_users``."""
    ctx = await resolve_license_context()
    max_users = effective_max_users(ctx)
    active = await count_named_seats(tenant_id=tenant_id)
    if active >= max_users:
        raise PermissionError(
            f"named seat limit reached ({active}/{max_users}); upgrade pack or free a seat"
        )
    return {"active": active, "max": max_users}
