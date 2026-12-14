"""Shared on-demand RBI session helpers (admin, appeal inspect, user self-service)."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urlencode, urlparse

from fastapi import HTTPException, status
from prometheus_client import Counter

from . import config, database
from .classifier_io import (
    destroy_rbi_session,
    is_rbi_available,
    list_rbi_images,
    sanitize_url_for_logging,
)
from .rbi import engine as rbi_engine
from .rbi.goblin_hop import parse_iso_utc, redact as redact_hop_connect_url, target_host
from .rbi_service_helpers import (
    enforce_anonymous_rbi_per_ip_capacity,
    enforce_anonymous_rbi_rate,
    mint_ephemeral_anon_requester,
    resolve_rbi_requester,
)

logger = logging.getLogger(__name__)

# F-029: cancel a background launch nobody polls for (seconds). Overridable in tests.
RBI_LAUNCH_IDLE_CANCEL_SEC = 60
# Signed poll token lifetime (short-lived; matches launch store TTL).
RBI_POLL_TOKEN_TTL_SEC = 180
RBI_POLL_TOKEN_HEADER = "x-amastan-rbi-poll-token"
_LAUNCH_PREFIX = "swg:rbi:launch:"
# P3: the Goblin ticket lives in its own key and is redeemed with one GETDEL (atomic).
_LAUNCH_TICKET_PREFIX = "swg:rbi:launch-ticket:"
# r4 P4 races: a poll never rewrites the launch document. Arming is one SET NX on its own key
# (the requester's first poll writes a time; the idle cancel writes "cancelled": the first wins),
# and the redeemed flag is its own key. The runner is the only writer of the document.
_LAUNCH_ARM_PREFIX = "swg:rbi:launch-arm:"
_LAUNCH_REDEEMED_PREFIX = "swg:rbi:launch-redeemed:"
_ARM_CANCELLED = "cancelled"
_LAUNCH_TTL_SEC = 180
_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_-]+")
# Sessions of these purposes are one browser per person: a new host ends the other-host ones
# (F-048). Admin create matches the staff path (pf23-rbi-admin). Appeal inspect stays a
# separate tool seat against the global pool.
_ONE_HOST_PURPOSES = frozenset({"user_block", "user_request", "saas_rbi", "admin"})
# P2: fixed label; the poll key is HMAC(secret material, label), never the material itself.
_POLL_KEY_LABEL = b"amastan-rbi-poll-token-key-v1"
_POLL_KEY_REFUSAL_LOGGED = False
_launch_locks: dict[str, asyncio.Lock] = {}
_launch_tasks: dict[str, asyncio.Task] = {}

PURPOSE_ADMIN = "admin"
PURPOSE_APPEAL_INSPECT = "appeal_inspect"
PURPOSE_USER_BLOCK = "user_block"
PURPOSE_USER_REQUEST = "user_request"
PURPOSE_SAAS_RBI = "saas_rbi"

VALID_PURPOSES = frozenset(
    {
        PURPOSE_ADMIN,
        PURPOSE_APPEAL_INSPECT,
        PURPOSE_USER_BLOCK,
        PURPOSE_USER_REQUEST,
        PURPOSE_SAAS_RBI,
    }
)

saas_rbi_capacity_full_total = Counter(
    "saas_rbi_capacity_full_total",
    "SaaS RBI handoffs that hit pool-full / create-fail (busy_page path)",
)
saas_rbi_overflow_degraded_total = Counter(
    "saas_rbi_overflow_degraded_total",
    "SaaS RBI handoffs that degraded to allow_detect (RBI_OVERFLOW_ACTION=degrade)",
)
saas_rbi_session_reuse_total = Counter(
    "saas_rbi_session_reuse_total",
    "SaaS RBI handoffs that reused an existing active session for the user",
)


def require_rbi_collection() -> None:
    if database.rbi_sessions_collection is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="RBI session storage not initialized",
        )


def _expires_at_from_created(
    created: dict[str, Any], *, now: datetime, duration_minutes: int
) -> datetime:
    raw = created.get("expires_at")
    if raw:
        try:
            parsed = parse_iso_utc(str(raw))
            if parsed is not None:
                return parsed
        except (TypeError, ValueError):
            pass
    return now + timedelta(minutes=max(5, int(duration_minutes)))


def _store_connect_url(url: str | None) -> str | None:
    if not url:
        return None
    return redact_hop_connect_url(url)


def serialize_rbi_session(doc: dict) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    expires = doc.get("expires_at")
    if isinstance(expires, datetime) and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    remaining = None
    if isinstance(expires, datetime) and doc.get("status") == "active":
        remaining = max(0, int((expires - now).total_seconds()))
    sid = doc.get("rbi_session_id") or doc.get("kasm_id")
    return {
        "kasm_id": doc.get("kasm_id") or sid,
        "rbi_session_id": sid,
        "engine": doc.get("engine") or "goblin",
        "reused": bool(doc.get("reused")),
        "connect_url": doc.get("connect_url"),
        "target_url": doc.get("target_url"),
        "image_id": doc.get("image_id"),
        "image_name": doc.get("image_name"),
        "created_by": doc.get("created_by"),
        "requester_user_id": doc.get("requester_user_id"),
        "tenant_id": doc.get("tenant_id"),
        "purpose": doc.get("purpose") or PURPOSE_ADMIN,
        "appeal_id": doc.get("appeal_id"),
        "status": doc.get("status"),
        "session_ip": (doc.get("session_ip") or None),
        "created_at": doc.get("created_at").isoformat() if doc.get("created_at") else None,
        "expires_at": expires.isoformat() if isinstance(expires, datetime) else None,
        "destroyed_at": doc.get("destroyed_at").isoformat() if doc.get("destroyed_at") else None,
        "remaining_seconds": remaining,
        "duration_minutes": doc.get("duration_minutes"),
    }


async def count_active_sessions(
    *,
    tenant_id: str | None = None,
    requester_user_id: str | None = None,
) -> int:
    require_rbi_collection()
    filt: dict[str, Any] = {"status": "active"}
    if tenant_id:
        filt["tenant_id"] = tenant_id
    if requester_user_id:
        filt["requester_user_id"] = requester_user_id
    return await database.rbi_sessions_collection.count_documents(filt)


async def count_active_sessions_soft(
    *,
    tenant_id: str | None = None,
    requester_user_id: str | None = None,
) -> int:
    if database.rbi_sessions_collection is None:
        return 0
    filt: dict[str, Any] = {"status": "active"}
    if tenant_id:
        filt["tenant_id"] = tenant_id
    if requester_user_id:
        filt["requester_user_id"] = requester_user_id
    return int(await database.rbi_sessions_collection.count_documents(filt))


async def find_active_session_for_user(
    tenant_id: str,
    requester_user_id: str | None,
    *,
    target_url: str | None = None,
) -> dict[str, Any] | None:
    """Newest active session for the user.

    When ``target_url`` is set (F-048), only a session whose stored target host equals the
    new host is returned. Callers that need any session (capacity checks) omit ``target_url``.
    """
    uid = (requester_user_id or "").strip()
    tenant = (tenant_id or "global").strip() or "global"
    if not uid or database.rbi_sessions_collection is None:
        return None
    now = datetime.now(timezone.utc)
    filt: dict[str, Any] = {
        "status": "active",
        "tenant_id": tenant,
        "requester_user_id": uid,
        "expires_at": {"$gt": now},
        "rbi_session_id": {"$exists": True, "$nin": [None, ""]},
    }
    want_host = target_host(target_url) if target_url else None
    if want_host:
        # Prefer an exact host match; scan newest-first among the user's active sessions.
        cursor = database.rbi_sessions_collection.find(filt)
        if hasattr(cursor, "sort"):
            cursor = cursor.sort([("created_at", -1)])
        rows = await cursor.to_list(length=50) if hasattr(cursor, "to_list") else []
        if not rows and hasattr(database.rbi_sessions_collection, "find_one"):
            # Fake store / minimal drivers: fall back to repeated find_one without host, then filter.
            doc = await database.rbi_sessions_collection.find_one(filt, sort=[("created_at", -1)])
            rows = [doc] if doc else []
        for doc in rows:
            if not doc:
                continue
            if target_host(doc.get("target_url")) == want_host:
                return doc
        return None
    doc = await database.rbi_sessions_collection.find_one(
        filt,
        sort=[("created_at", -1)],
    )
    return doc


async def goblin_session_alive(session_id: str, *, timeout_sec: float = 2.0) -> bool:
    """F-107: ask Goblin whether the session still exists (one call, 2 s)."""
    return await rbi_engine.session_alive(session_id, timeout_sec=timeout_sec)


async def mark_session_ended(session_id: str, *, reason: str = "ended") -> None:
    if database.rbi_sessions_collection is None or not (session_id or "").strip():
        return
    sid = session_id.strip()
    doc = await database.rbi_sessions_collection.find_one(
        {"rbi_session_id": sid, "status": "active"}
    )
    if doc is None:
        doc = await database.rbi_sessions_collection.find_one(
            {"kasm_id": sid, "status": "active"}
        )
    now = datetime.now(timezone.utc)
    await database.rbi_sessions_collection.update_one(
        {"rbi_session_id": sid, "status": "active"},
        {"$set": {"status": "ended", "destroyed_at": now, "destroy_reason": reason}},
    )
    if doc is not None:
        try:
            from .policy.source_identity import forget_rbi_session_source

            await forget_rbi_session_source(
                tenant_id=str(doc.get("tenant_id") or "global"),
                session_ip=doc.get("session_ip"),
            )
        except Exception:  # noqa: BLE001
            logger.debug("rbi_session_by_ip forget on end skipped id=%s", sid, exc_info=True)


async def _end_other_host_sessions(
    *,
    tenant_id: str,
    requester_user_id: str,
    keep_host: str | None,
) -> None:
    """End active sessions for the user whose target host differs (Goblin has no navigate API)."""
    if database.rbi_sessions_collection is None or not keep_host:
        return
    now = datetime.now(timezone.utc)
    filt = {
        "status": "active",
        "tenant_id": tenant_id,
        "requester_user_id": requester_user_id,
        "expires_at": {"$gt": now},
    }
    cursor = database.rbi_sessions_collection.find(filt)
    rows = await cursor.to_list(length=50) if hasattr(cursor, "to_list") else []
    for doc in rows:
        sid = str(doc.get("rbi_session_id") or doc.get("kasm_id") or "")
        if not sid:
            continue
        if target_host(doc.get("target_url")) == keep_host:
            continue
        try:
            await rbi_engine.destroy(sid)
        except Exception:  # noqa: BLE001
            logger.debug("destroy other-host session failed id=%s", sid, exc_info=True)
        await mark_session_ended(sid, reason="host_changed")


# "Gone" for reconcile (pf21-rbi-leak): missing from Goblin's list (GET /v1/sessions
# with include_dead=False — the hop client's default) OR listed with one of these
# statuses. ``destroying`` is intentionally *not* gone: it still occupies a seat
# until Goblin drops it from the live list. Unknown listed statuses keep counting
# (fail closed).
_GOBLIN_GONE_STATUSES = frozenset(
    {"dead", "ended", "exited", "error", "destroyed", "container_exited"}
)
# Still occupying capacity while Goblin lists them (include_dead=False).
_GOBLIN_LIVE_STATUSES = frozenset({"pending", "running", "destroying"})


def _goblin_status_means_gone(status: str | None) -> bool:
    raw = (status or "").strip().lower()
    if not raw:
        return False
    if raw in _GOBLIN_GONE_STATUSES:
        return True
    if raw in _GOBLIN_LIVE_STATUSES:
        return False
    # Unknown but listed: fail closed (keep counting).
    return False


async def _goblin_session_status_map() -> dict[str, str] | None:
    """Goblin session id → status. ``None`` when Goblin is unreachable (fail closed).

    Uses the hop list (include_dead=False): a session absent from this map is gone.
    """
    from .rbi import goblin_hop as hop

    client = rbi_engine.hop_client()
    if client is None:
        return None
    try:
        rows = await client.list_sessions()
    except hop.GoblinHopError:
        return None
    except Exception:  # noqa: BLE001
        logger.warning("Goblin session list for reconcile failed", exc_info=True)
        return None
    out: dict[str, str] = {}
    for row in rows or ():
        sid = str(getattr(row, "id", None) or "").strip()
        if not sid:
            continue
        out[sid] = str(getattr(row, "status", None) or "")
    return out


def _created_at_before_snapshot(doc: dict[str, Any], snapshot_started_at: datetime) -> bool:
    """True when the row is eligible for this snapshot (created before list start).

    Rows with ``created_at >= snapshot_started_at`` are concurrent creates and must
    not be ended by this reconcile (TOCTOU). Missing ``created_at`` is treated as
    pre-snapshot so old seats still clear.
    """
    created = doc.get("created_at")
    if not isinstance(created, datetime):
        return True
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return created < snapshot_started_at


async def _goblin_reuse_disposition(session_id: str) -> str:
    """How a create path should treat ``session_id`` for reuse.

    ``running`` — Goblin lists it as running (only safe reuse).
    ``gone`` — missing from the live list or a gone status (end the Mongo row).
    ``live_other`` — listed as pending/destroying/unknown (keep counting, no reuse).
    ``unknown`` — Goblin unreachable (fail closed: no reuse, no end).
    """
    sid = (session_id or "").strip()
    if not sid:
        return "gone"
    snapshot = await _goblin_session_status_map()
    if snapshot is None:
        return "unknown"
    if sid not in snapshot or _goblin_status_means_gone(snapshot.get(sid)):
        return "gone"
    if (snapshot.get(sid) or "").strip().lower() == "running":
        return "running"
    return "live_other"


async def reconcile_active_sessions_with_goblin() -> list[str]:
    """End Mongo ``status=active`` rows whose Goblin container is gone (pf21-rbi-leak).

    Reconciles the same set ``count_active_sessions`` counts (every ``status=active``
    row, expired or not). Call before reuse finds and capacity checks on create, and
    on admin list. When Goblin is unreachable, return without ending anything so
    seats keep counting (fail closed).

    Records ``snapshot_started_at`` *before* the Goblin list; only rows with
    ``created_at < snapshot_started_at`` are ended, so a create that lands between
    the list and the Mongo scan is never closed by this snapshot.
    """
    if database.rbi_sessions_collection is None:
        return []
    snapshot_started_at = datetime.now(timezone.utc)
    snapshot = await _goblin_session_status_map()
    if snapshot is None:
        return []
    cursor = database.rbi_sessions_collection.find({"status": "active"})
    rows = await cursor.to_list(length=500) if hasattr(cursor, "to_list") else []
    ended: list[str] = []
    for doc in rows:
        if not _created_at_before_snapshot(doc, snapshot_started_at):
            continue
        sid = str(doc.get("rbi_session_id") or doc.get("kasm_id") or "")
        if not sid:
            continue
        if sid not in snapshot or _goblin_status_means_gone(snapshot.get(sid)):
            await mark_session_ended(sid, reason="container_exited")
            ended.append(sid)
    if ended:
        logger.info("Marked %s RBI sessions ended (Goblin container exited/missing)", len(ended))
    return ended


async def reconcile_sessions_after_goblin_restart() -> list[str]:
    """F-107: at sidecar start, mark Mongo sessions Goblin no longer lists as ended."""
    if database.rbi_sessions_collection is None:
        return []
    try:
        live = await rbi_engine.list_live_session_ids()
    except Exception:  # noqa: BLE001
        logger.warning("Goblin session list on startup failed", exc_info=True)
        return []
    now = datetime.now(timezone.utc)
    cursor = database.rbi_sessions_collection.find({"status": "active", "expires_at": {"$gt": now}})
    rows = await cursor.to_list(length=500) if hasattr(cursor, "to_list") else []
    ended: list[str] = []
    for doc in rows:
        sid = str(doc.get("rbi_session_id") or doc.get("kasm_id") or "")
        if not sid or sid in live:
            continue
        await mark_session_ended(sid, reason="goblin_missing")
        ended.append(sid)
    if ended:
        logger.info("Marked %s RBI sessions ended (missing from Goblin)", len(ended))
    return ended


async def write_rbi_session_activity(
    *,
    url: str,
    user_id: str,
    client_ip: str | None = None,
    decided_by: str | None = None,
    tenant_id: str = "global",
    via: str = "rbi_session",
    target: str | None = None,
    verdict: str = "rbi",
) -> None:
    """Activity row for session start or in-session traffic (``via=rbi_session``)."""
    _ = target  # present for Activity shape / tests; logged via response_flags
    try:
        from .classifier_io import log_request

        await log_request(
            url,
            edge=None,
            heavy=None,
            final=None,
            verdict=verdict or "rbi",
            user_id=user_id or "anonymous",
            client_ip=client_ip,
            channel="web",
            reason="rbi_session",
            decided_by=(decided_by or "override"),
            ai_used=False,
            response_flags=f"via={via or 'rbi_session'}",
        )
    except Exception:  # noqa: BLE001
        logger.debug(
            "rbi session Activity write skipped via=%s user=%s target=%s decided_by=%s tenant=%s",
            via,
            user_id,
            sanitize_url_for_logging(target or url),
            decided_by or "override",
            tenant_id,
            exc_info=True,
        )


async def find_active_session_by_ip(
    session_ip: str | None,
    *,
    tenant_id: str = "global",
) -> dict[str, Any] | None:
    """Return the active RBI session row for a Goblin container address, if any."""
    addr = (session_ip or "").strip()
    if not addr or database.rbi_sessions_collection is None:
        return None
    now = datetime.now(timezone.utc)
    return await database.rbi_sessions_collection.find_one(
        {
            "session_ip": addr,
            "status": "active",
            "tenant_id": (tenant_id or "global").strip() or "global",
            "expires_at": {"$gt": now},
        }
    )


async def apply_session_no_loop(
    *,
    verdict: str,
    client_ip: str | None,
    tenant_id: str = "global",
    url: str | None = None,
) -> dict[str, Any]:
    """W3-R2 no-loop: RBI verdict from a live session address becomes allow; block stays block."""
    v = (verdict or "").strip().lower()
    row = await find_active_session_by_ip(client_ip, tenant_id=tenant_id)
    if row is None:
        return {"verdict": v, "via": None}
    out: dict[str, Any] = {
        "via": "rbi_session",
        "requester_user_id": row.get("requester_user_id") or row.get("created_by"),
        "rbi_session_id": row.get("rbi_session_id") or row.get("kasm_id"),
        "url": url,
    }
    if v == "rbi":
        out["verdict"] = "allow"
    else:
        out["verdict"] = v
    return out


async def record_session_traffic_activity(
    *,
    client_ip: str | None,
    tenant_id: str,
    url: str,
    verdict: str,
    decided_by: str | None = None,
) -> None:
    """Write one Activity row for traffic that originated inside a live RBI session."""
    row = await find_active_session_by_ip(client_ip, tenant_id=tenant_id)
    if row is None:
        return
    await write_rbi_session_activity(
        url=url,
        user_id=str(row.get("requester_user_id") or row.get("created_by") or "anonymous"),
        client_ip=client_ip,
        decided_by=decided_by or "override",
        tenant_id=tenant_id,
        via="rbi_session",
        target=url,
        verdict=verdict,
    )


async def _handoff_from_tracked_doc(
    doc: dict[str, Any],
    *,
    max_sessions: int,
) -> dict[str, Any]:
    sid = str(doc.get("rbi_session_id") or doc.get("kasm_id") or "")
    fresh = await rbi_engine.issue_fresh_ticket(sid)
    saas_rbi_session_reuse_total.inc()
    return {
        "status": "reuse",
        "connect_url": fresh,
        "kasm_id": sid,
        "rbi_session_id": sid,
        "reused": True,
        "engine": doc.get("engine") or "goblin",
        "active": await count_active_sessions_soft(),
        "max_sessions": max_sessions,
    }


def _rbi_capacity_http(reason: str = "max_sessions") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail={"error": "rbi_capacity", "reason": reason},
    )


def capacity_exhausted(active: int | None = None) -> bool:
    max_sessions = rbi_engine.rbi_max_sessions()
    if active is None:
        return False
    return int(active) >= max_sessions


# Staff busy page copy (EN/FR/AR). Per-user refusals must not claim global seats are busy.
_CAPACITY_BUSY_COPY: dict[str, dict[str, str]] = {
    "en-US": {
        "lang": "en",
        "dir": "ltr",
        "title_global": "Safe browser busy — Amastan",
        "h1_global": "Safe browser seats are busy",
        "p1_global": (
            "All isolated browser seats are in use ({active}/{max_sessions}). "
            "This is a capacity limit, not a content block of the destination."
        ),
        "p2_global": "Please wait a few minutes and retry, or ask an operator to free a session.",
        "title_user": "Safe browser in use — Amastan",
        "h1_user": "You already have a safe-browser window open",
        "p1_user": (
            "Each person may use one safe-browser window at a time. "
            "Close the other window or wait for it to end, then try again."
        ),
        "p2_user": "This is a per-person limit, not a content block of the destination.",
    },
    "fr-FR": {
        "lang": "fr",
        "dir": "ltr",
        "title_global": "Navigateur sécurisé occupé — Amastan",
        "h1_global": "Les places de navigateur sécurisé sont occupées",
        "p1_global": (
            "Toutes les places de navigateur isolé sont utilisées ({active}/{max_sessions}). "
            "Il s'agit d'une limite de capacité, pas d'un blocage du contenu de la destination."
        ),
        "p2_global": (
            "Veuillez patienter quelques minutes puis réessayer, "
            "ou demander à un opérateur de libérer une session."
        ),
        "title_user": "Navigateur sécurisé déjà ouvert — Amastan",
        "h1_user": "Vous avez déjà une fenêtre de navigateur sécurisé ouverte",
        "p1_user": (
            "Chaque personne ne peut utiliser qu'une fenêtre de navigateur sécurisé à la fois. "
            "Fermez l'autre fenêtre ou attendez qu'elle se termine, puis réessayez."
        ),
        "p2_user": "Il s'agit d'une limite par personne, pas d'un blocage du contenu de la destination.",
    },
    "ar-SA": {
        "lang": "ar",
        "dir": "rtl",
        "title_global": "المتصفح الآمن مشغول — Amastan",
        "h1_global": "مقاعد المتصفح الآمن مشغولة",
        "p1_global": (
            "جميع مقاعد المتصفح المعزول قيد الاستخدام ({active}/{max_sessions}). "
            "هذا حد للسعة وليس حظرًا لمحتوى الوجهة."
        ),
        "p2_global": "يرجى الانتظار بضع دقائق ثم إعادة المحاولة، أو اطلب من مشغّل تحرير جلسة.",
        "title_user": "المتصفح الآمن قيد الاستخدام — Amastan",
        "h1_user": "لديك بالفعل نافذة متصفح آمن مفتوحة",
        "p1_user": (
            "يمكن لكل شخص استخدام نافذة متصفح آمن واحدة في الوقت نفسه. "
            "أغلق النافذة الأخرى أو انتظر انتهاءها ثم أعد المحاولة."
        ),
        "p2_user": "هذا حد لكل شخص، وليس حظرًا لمحتوى الوجهة.",
    },
}


def capacity_busy_html(
    *,
    active: int,
    max_sessions: int,
    target_url: str = "",
    reason: str = "max_sessions",
    locale: str | None = None,
) -> str:
    _ = target_url  # never echo internal targets or parameter names on the staff page (P-b)
    try:
        from .block_page_i18n import pick_locale

        loc = pick_locale(locale)
    except Exception:  # noqa: BLE001
        loc = (locale or "en-US").strip() or "en-US"
    copy = _CAPACITY_BUSY_COPY.get(loc) or _CAPACITY_BUSY_COPY["en-US"]
    per_user = (reason or "").strip() == "max_sessions_per_user"
    title = copy["title_user" if per_user else "title_global"]
    h1 = copy["h1_user" if per_user else "h1_global"]
    p1 = copy["p1_user" if per_user else "p1_global"].format(
        active=int(active), max_sessions=int(max_sessions)
    )
    p2 = copy["p2_user" if per_user else "p2_global"]
    return (
        "<!DOCTYPE html>"
        f"<html lang=\"{copy['lang']}\" dir=\"{copy['dir']}\"><head><meta charset=\"utf-8\"/>"
        f"<title>{title}</title></head>"
        "<body style=\"font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem\">"
        "<p style=\"font-size:0.75rem;letter-spacing:0.08em;text-transform:uppercase;color:#0f766e\">Amastan</p>"
        f"<h1>{h1}</h1>"
        f"<p>{p1}</p>"
        f"<p>{p2}</p>"
        "</body></html>"
    )


async def assert_global_capacity() -> None:
    max_sessions = rbi_engine.rbi_max_sessions()
    active = await count_active_sessions()
    if active >= max_sessions:
        raise _rbi_capacity_http("max_sessions")


def is_tor_workspace_name(name: str | None) -> bool:
    low = (name or "").strip().lower()
    if not low:
        return False
    if "tor-browser" in low or "tor browser" in low:
        return True
    tokens = set(low.replace("-", " ").replace("_", " ").split())
    return "tor" in tokens


async def resolve_image(image_id: str | None, browser: str | None) -> tuple[str, str]:
    if browser and is_tor_workspace_name(browser):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Tor browser images are not permitted",
        )
    images = await list_rbi_images()
    enabled = [i for i in images if i.get("enabled") is not False]
    if not enabled and images:
        enabled = images
    enabled = [
        i for i in enabled if not is_tor_workspace_name(str(i.get("friendly_name") or i.get("name") or ""))
    ]
    if not enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No Goblin workspace images available",
        )

    if image_id:
        for img in enabled:
            if str(img.get("image_id") or "") == image_id:
                return image_id, str(img.get("friendly_name") or img.get("name") or image_id)
        for img in images:
            if str(img.get("image_id") or "") == image_id and is_tor_workspace_name(
                str(img.get("friendly_name") or img.get("name") or "")
            ):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Tor browser images are not permitted",
                )
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="unknown image_id")

    if browser:
        want = browser.strip().lower()
        for img in enabled:
            name = str(img.get("friendly_name") or img.get("name") or "").lower()
            if want in name or name in want:
                iid = str(img.get("image_id") or "")
                return iid, str(img.get("friendly_name") or img.get("name") or iid)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"no workspace matching browser={browser!r}",
        )

    first = enabled[0]
    iid = str(first.get("image_id") or "firefox")
    return iid, str(first.get("friendly_name") or first.get("name") or iid)


async def persist_rbi_session_doc(
    *,
    created: dict[str, Any],
    url: str | None,
    duration_minutes: int,
    purpose: str,
    created_by: str,
    tenant_id: str,
    requester_user_id: str | None = None,
    appeal_id: str | None = None,
    image_id: str | None = None,
    image_name: str | None = None,
    anonymous_client_ip: str | None = None,
) -> dict[str, Any]:
    if database.rbi_sessions_collection is None:
        return {
            "kasm_id": created.get("kasm_id"),
            "rbi_session_id": created.get("rbi_session_id"),
            "connect_url": created.get("connect_url"),
            "status": "untracked",
        }
    now = datetime.now(timezone.utc)
    duration = max(5, int(duration_minutes))
    sid = created.get("rbi_session_id") or created.get("kasm_id")
    connect = _store_connect_url(created.get("connect_url"))
    doc = {
        "kasm_id": sid,
        "rbi_session_id": sid,
        "engine": created.get("engine") or "goblin",
        "reused": bool(created.get("reused")),
        "hop_user_key": created.get("user_key"),
        "connect_url": connect,
        "target_url": url,
        "image_id": image_id,
        "image_name": image_name,
        "created_by": created_by,
        "requester_user_id": requester_user_id or created_by,
        "tenant_id": tenant_id,
        "purpose": purpose,
        "appeal_id": appeal_id,
        "status": "active",
        "expires_at": _expires_at_from_created(created, now=now, duration_minutes=duration),
        "duration_minutes": duration,
        "destroyed_at": None,
    }
    if anonymous_client_ip:
        doc["anonymous_client_ip"] = anonymous_client_ip.strip()
    session_ip = (created.get("session_ip") or "").strip()
    if session_ip:
        doc["session_ip"] = session_ip
    live_connect = created.get("connect_url")
    await database.rbi_sessions_collection.update_one(
        {"rbi_session_id": sid},
        {"$set": doc, "$setOnInsert": {"created_at": now}},
        upsert=True,
    )
    if session_ip:
        try:
            from .policy.source_identity import SourceBinding, remember_rbi_session_source, resolve_source

            prior = await resolve_source(tenant_id, anonymous_client_ip)
            await remember_rbi_session_source(
                tenant_id=tenant_id,
                session_ip=session_ip,
                binding=SourceBinding(
                    device_id=prior.device_id,
                    hostname=prior.hostname,
                    os_user=prior.os_user or (requester_user_id or created_by or ""),
                    client_ip=session_ip,
                ),
                requester_user_id=requester_user_id or created_by or "anonymous",
                session_id=str(sid or ""),
                ttl_seconds=max(60, duration * 60),
            )
        except Exception:  # noqa: BLE001
            logger.debug("rbi session_ip identity bind skipped", exc_info=True)
    logger.info(
        "RBI session created purpose=%s session_id=%s url=%s duration=%sm",
        purpose,
        sid,
        sanitize_url_for_logging(url) if url else "(none)",
        duration,
    )
    out = serialize_rbi_session(doc)
    if live_connect:
        out["connect_url"] = live_connect
    return out


async def _assert_per_user_capacity(*, tenant_id: str, requester_user_id: str) -> None:
    cap = rbi_engine.rbi_max_sessions_per_user()
    active = await count_active_sessions(tenant_id=tenant_id, requester_user_id=requester_user_id)
    if active >= cap:
        raise _rbi_capacity_http("max_sessions_per_user")


async def create_tracked_rbi_session(
    *,
    url: str | None,
    duration_minutes: int,
    purpose: str,
    created_by: str,
    tenant_id: str,
    requester_user_id: str | None = None,
    appeal_id: str | None = None,
    image_id: str | None = None,
    browser: str | None = None,
) -> dict[str, Any]:
    require_rbi_collection()
    if purpose not in VALID_PURPOSES:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="invalid purpose")
    if not await is_rbi_available():
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="rbi_unavailable")

    user = requester_user_id or created_by or "anonymous"
    tenant = (tenant_id or "global").strip() or "global"
    want_host = target_host(url)
    # pf21-rbi-leak: reconcile before reuse find; only reuse Goblin-listed running.
    await reconcile_active_sessions_with_goblin()
    existing = await find_active_session_for_user(tenant, user, target_url=url)
    if existing:
        sid = str(existing.get("rbi_session_id") or existing.get("kasm_id") or "")
        disposition = await _goblin_reuse_disposition(sid) if sid else "gone"
        if disposition == "running":
            try:
                fresh = await rbi_engine.issue_fresh_ticket(sid)
            except rbi_engine.RbiCapacityError as exc:
                raise _rbi_capacity_http(getattr(exc, "reason", "max_sessions")) from exc
            except rbi_engine.RbiForbiddenError as exc:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={"error": "rbi_forbidden", "message": str(exc)},
                ) from exc
            except rbi_engine.RbiUnavailableError:
                raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="rbi_unavailable")
            created = {
                "rbi_session_id": sid,
                "kasm_id": sid,
                "connect_url": fresh,
                "expires_at": existing.get("expires_at"),
                "reused": True,
                "engine": "goblin",
                "user_key": existing.get("hop_user_key"),
            }
            out = await persist_rbi_session_doc(
                created=created,
                url=url,
                duration_minutes=duration_minutes,
                purpose=purpose,
                created_by=created_by,
                tenant_id=tenant,
                requester_user_id=user,
                appeal_id=appeal_id,
                image_id=existing.get("image_id"),
                image_name=existing.get("image_name"),
            )
            out["reused"] = True
            return out
        if disposition == "gone" and sid:
            await mark_session_ended(sid, reason="container_exited")
        # unknown / live_other: no reuse, keep counting (fail closed).
    if purpose in _ONE_HOST_PURPOSES:
        await _end_other_host_sessions(tenant_id=tenant, requester_user_id=user, keep_host=want_host)

    await _assert_per_user_capacity(tenant_id=tenant, requester_user_id=user)
    await assert_global_capacity()

    resolved_image_id, image_name = await resolve_image(image_id, browser)
    try:
        created = await rbi_engine.open_for_user(
            tenant_id,
            user,
            url,
            image_id=resolved_image_id,
            ttl_minutes=duration_minutes,
        )
    except rbi_engine.RbiCapacityError as exc:
        raise _rbi_capacity_http(getattr(exc, "reason", "max_sessions")) from exc
    except rbi_engine.RbiForbiddenError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "rbi_forbidden", "message": str(exc)},
        ) from exc
    except rbi_engine.RbiUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="rbi_unavailable",
        ) from exc

    if not created.get("connect_url"):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to create RBI session",
        )

    return await persist_rbi_session_doc(
        created=created,
        url=url,
        duration_minutes=duration_minutes,
        purpose=purpose,
        created_by=created_by,
        tenant_id=tenant_id,
        requester_user_id=requester_user_id,
        appeal_id=appeal_id,
        image_id=resolved_image_id,
        image_name=image_name,
    )


async def create_or_reuse_saas_rbi_session(
    *,
    url: str,
    user_id: str,
    tenant_id: str = "global",
    client_ip: str | None = None,
    decided_by: str | None = None,
) -> dict[str, Any]:
    max_sessions = rbi_engine.rbi_max_sessions()
    tenant, requester, _hop_user, anon_ip = resolve_rbi_requester(
        tenant_id=tenant_id,
        user_id=user_id,
        client_ip=client_ip,
    )
    anon_ip_str = (client_ip or "").strip() if anon_ip else ""

    if anon_ip and anon_ip_str:
        requester = mint_ephemeral_anon_requester(anon_ip_str)

    want_host = target_host(url)
    # pf21-rbi-leak: reconcile before reuse find; only reuse Goblin-listed running.
    await reconcile_active_sessions_with_goblin()
    # IP-keyed anonymous requesters must not share one browser behind NAT.
    existing = await find_active_session_for_user(tenant, requester, target_url=url)
    if existing and not anon_ip:
        sid = str(existing.get("rbi_session_id") or existing.get("kasm_id") or "")
        disposition = await _goblin_reuse_disposition(sid) if sid else "gone"
        if disposition == "running":
            try:
                return await _handoff_from_tracked_doc(existing, max_sessions=max_sessions)
            except rbi_engine.RbiUnavailableError:
                pass
        elif disposition == "gone" and sid:
            await mark_session_ended(sid, reason="container_exited")
        # unknown / live_other: no reuse, keep counting (fail closed).
    if not anon_ip:
        await _end_other_host_sessions(tenant_id=tenant, requester_user_id=requester, keep_host=want_host)

    if requester == "anonymous" and not anon_ip:
        if await enforce_anonymous_rbi_rate(client_ip=client_ip):
            return {"status": "create_failed", "active": 0, "max_sessions": max_sessions, "reason": "rate_limited"}
        return {"status": "create_failed", "active": 0, "max_sessions": max_sessions, "reason": "identity_required"}

    if anon_ip and await enforce_anonymous_rbi_rate(client_ip=client_ip):
        return {"status": "create_failed", "active": 0, "max_sessions": max_sessions, "reason": "rate_limited"}

    if anon_ip and await enforce_anonymous_rbi_per_ip_capacity(
        tenant_id=tenant, client_ip=client_ip
    ):
        return {
            "status": "capacity_full",
            "active": await count_active_sessions_soft(),
            "max_sessions": max_sessions,
            "reason": "max_anon_sessions_per_ip",
        }

    active = await count_active_sessions_soft()
    if capacity_exhausted(active):
        return {
            "status": "capacity_full",
            "active": active,
            "max_sessions": max_sessions,
            "reason": "max_sessions",
        }

    if not await is_rbi_available():
        return {
            "status": "create_failed",
            "active": active,
            "max_sessions": max_sessions,
        }

    try:
        await _assert_per_user_capacity(tenant_id=tenant, requester_user_id=requester)
    except HTTPException:
        return {
            "status": "capacity_full",
            "active": active,
            "max_sessions": max_sessions,
            "reason": "max_sessions_per_user",
        }

    duration = max(5, int(getattr(config, "SAAS_RBI_MINUTES", 15) or 15))
    try:
        resolved_image_id, image_name = await resolve_image(None, None)
    except HTTPException:
        resolved_image_id, image_name = "firefox", "firefox"

    try:
        created = await rbi_engine.open_for_user(
            tenant,
            requester,
            url,
            image_id=resolved_image_id,
            ttl_minutes=duration,
        )
    except rbi_engine.RbiCapacityError as exc:
        active2 = await count_active_sessions_soft()
        return {
            "status": "capacity_full",
            "active": active2,
            "max_sessions": max_sessions,
            "reason": getattr(exc, "reason", "max_sessions"),
        }
    except (rbi_engine.RbiUnavailableError, rbi_engine.RbiForbiddenError):
        return {
            "status": "create_failed",
            "active": await count_active_sessions_soft(),
            "max_sessions": max_sessions,
        }

    if not created.get("connect_url"):
        active2 = await count_active_sessions_soft()
        if capacity_exhausted(active2):
            return {
                "status": "capacity_full",
                "active": active2,
                "max_sessions": max_sessions,
                "reason": "max_sessions",
            }
        return {
            "status": "create_failed",
            "active": active2,
            "max_sessions": max_sessions,
        }

    if created.get("reused"):
        saas_rbi_session_reuse_total.inc()

    await persist_rbi_session_doc(
        created=created,
        url=url,
        duration_minutes=duration,
        purpose=PURPOSE_SAAS_RBI,
        created_by="saas_rbi_policy",
        tenant_id=tenant,
        requester_user_id=requester,
        image_id=resolved_image_id,
        image_name=image_name,
        anonymous_client_ip=anon_ip_str or None,
    )
    if not created.get("reused"):
        try:
            await write_rbi_session_activity(
                url=url,
                user_id=requester,
                client_ip=client_ip,
                decided_by=decided_by,
                tenant_id=tenant,
                via="rbi_session",
                target=url,
            )
        except Exception:  # noqa: BLE001
            logger.debug("rbi Activity after create skipped", exc_info=True)
    status = "reuse" if created.get("reused") else "ok"
    return {
        "status": status,
        "connect_url": created["connect_url"],
        "kasm_id": created.get("kasm_id"),
        "rbi_session_id": created.get("rbi_session_id"),
        "reused": bool(created.get("reused")),
        "engine": "goblin",
        "active": await count_active_sessions_soft(),
        "max_sessions": max_sessions,
    }


def public_appeal_base_url(*, for_form: bool = False, for_poll: bool = False) -> str:
    """Staff-facing base for appeal forms and the remote-browser launch (F-167).

    When ``for_form`` or ``for_poll`` and the data TLS listener exists, ``https://<data>:8443`` so
    the appeal token and the launch poll token never cross the LAN in clear. One origin per box
    (W3-R1 r4 ruling b): the Preparing page and its status poll both use this base, so the poll
    is same-origin; without the TLS listener both are on the plain ``APPEAL_BASE_URL`` (``:80``).
    """
    data = (getattr(config, "SWG_DATA_IP", None) or "").strip()
    tls_port = int(getattr(config, "SIDECAR_PILOT_TLS_PORT", 0) or 0)
    appliance = bool(getattr(config, "SWG_APPLIANCE_MODE", False))
    if (for_form or for_poll) and appliance and tls_port and data and ":" not in data:
        return f"https://{data}:8443"
    configured = (getattr(config, "APPEAL_BASE_URL", None) or "").strip().rstrip("/")
    if configured:
        return configured
    if appliance and data and ":" not in data:
        return f"http://{data}"
    return ""


def appeal_uses_plain_http_fallback() -> bool:
    base = public_appeal_base_url(for_form=True)
    if not base:
        return True
    return not base.lower().startswith("https://")


def _poll_signing_key() -> bytes | None:
    """HMAC key for launch poll tokens, derived from real secret material only.

    Material is ``JWT_SECRET_KEY`` or the JWT private PEM; the key is HMAC(material, fixed
    label), so it is never the signing material itself. With neither, there is no key: launches
    are refused (logged once) instead of hashing a public string anyone can recompute.
    """
    global _POLL_KEY_REFUSAL_LOGGED
    material = (getattr(config, "JWT_SECRET_KEY", None) or "").encode("utf-8")
    if not material:
        try:
            from .jwt_tokens import _load_jwt_private_key

            pem = _load_jwt_private_key()
            if isinstance(pem, bytes):
                material = pem
            elif pem:
                material = str(pem).encode("utf-8")
        except Exception:  # noqa: BLE001 — absence is reported once below
            logger.debug("rbi poll key: JWT private key not loadable", exc_info=True)
            material = b""
    if not material:
        if not _POLL_KEY_REFUSAL_LOGGED:
            _POLL_KEY_REFUSAL_LOGGED = True
            logger.error(
                "remote-browser launch refused: no JWT_SECRET_KEY or JWT private key to sign "
                "the launch poll token"
            )
        return None
    return hmac.new(material, _POLL_KEY_LABEL, hashlib.sha256).digest()


def rbi_poll_key_available() -> bool:
    """True when launch poll tokens can be signed (reported by ``/health``; r4 P4)."""
    return _poll_signing_key() is not None


def _decode_rbi_poll_token(token: str) -> str | None:
    """Strict base64url decode (r4 P2-1): the alphabet only, ``validate=True``, and the token must be
    the canonical encoding of what it decodes to (no junk, no padding, no altered unused bits)."""
    if not token or not _TOKEN_CHARS.fullmatch(token):
        return None
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != token:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def mint_rbi_poll_token(
    *,
    launch_id: str,
    user_id: str,
    client_ip: str | None,
    device_id: str | None = None,
    ttl_sec: int | None = None,
) -> str:
    """Signed short-lived token bound to launch id + requester (IP+identity, or device).

    Raises ``RuntimeError`` when there is no secret material (P2: never mint with a public key).
    """
    key = _poll_signing_key()
    if key is None:
        raise RuntimeError("no secret material for the launch poll token")
    exp = int(time.time()) + max(30, int(ttl_sec if ttl_sec is not None else RBI_POLL_TOKEN_TTL_SEC))
    nonce = secrets.token_hex(8)
    body = "|".join(
        [
            "v1",
            (launch_id or "").strip(),
            (user_id or "").strip() or "anonymous",
            (client_ip or "").strip(),
            (device_id or "").strip(),
            str(exp),
            nonce,
        ]
    )
    sig = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
    raw = f"{body}:{sig}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def verify_rbi_poll_token(
    token: str | None,
    *,
    launch_id: str,
    user_id: str,
    client_ip: str | None,
    device_id: str | None = None,
    request_client_ip: str | None = None,
) -> bool:
    """True when the token is valid, unexpired, and bound to this launch + requester."""
    decoded = _decode_rbi_poll_token(token or "")
    if decoded is None or ":" not in decoded:
        return False
    body, sig = decoded.rsplit(":", 1)
    key = _poll_signing_key()
    if key is None:
        return False
    expect = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, sig):
        return False
    parts = body.split("|")
    if len(parts) != 7 or parts[0] != "v1":
        return False
    _v, tok_lid, tok_user, tok_ip, tok_device, tok_exp, _nonce = parts
    if tok_lid != (launch_id or "").strip():
        return False
    if tok_user != ((user_id or "").strip() or "anonymous"):
        return False
    try:
        if int(tok_exp) < int(time.time()):
            return False
    except ValueError:
        return False
    bound_device = (device_id or "").strip()
    tok_device = (tok_device or "").strip()
    if (bound_device or tok_device) and tok_device != bound_device:
        return False
    # The caller's address must match the mint-time binding, device-bound tokens included (r4 P2-2).
    bound_ip = (client_ip or "").strip()
    if tok_ip != bound_ip:
        return False
    req_ip = (request_client_ip if request_client_ip is not None else bound_ip) or ""
    req_ip = req_ip.strip()
    if bound_ip and req_ip and req_ip != bound_ip:
        return False
    return True


def _inline_json(value: Any) -> str:
    """JSON for an inline ``<script>``: ``<``, ``>``, ``&``, U+2028 and U+2029 escaped (r4 P2-1),
    so no value can close the script element or break the statement."""
    return (
        json.dumps(value)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def preparing_page_csp(nonce: str, poll_url: str = "") -> str:
    """The Preparing page's policy: its own nonce-bearing style and script, polls to its own origin
    (or the absolute poll URL's origin), nothing else; never framed, no form, no base."""
    connect = "'self'"
    try:
        parsed = urlparse(poll_url or "")
        if parsed.scheme in ("http", "https") and parsed.netloc:
            connect = f"'self' {parsed.scheme}://{parsed.netloc}"
    except ValueError:
        pass
    return (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
        f"connect-src {connect}; img-src 'none'; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'"
    )


# r4 P4: the page stops after this many failed polls in a row (network or server errors) and
# says so quietly, instead of spinning. ~10 s with the 800 ms / 1200 ms intervals below.
_PREPARING_MAX_FAILURES = 8


def preparing_safe_browser_html(
    *,
    launch_id: str,
    poll_url: str,
    poll_token: str = "",
    locale: str = "en-US",
    nonce: str | None = None,
) -> str:
    """Staff-language Preparing page (W2-P strings + F-029).

    The script polls ``poll_url`` (same origin as the page: W3-R1 r4 ruling b) with the poll token
    in a header. Every value in the script is inline-escaped JSON; the token must be the canonical
    minted token (the page GET embeds nothing else). ``nonce`` binds the script and style to the
    page's ``Content-Security-Policy`` (``preparing_page_csp``); one is drawn when not given.
    """
    from .block_page_i18n import BLOCK_PAGE_STRINGS, pick_locale

    nonce = nonce or secrets.token_urlsafe(16)
    copy = BLOCK_PAGE_STRINGS.get(pick_locale(locale), BLOCK_PAGE_STRINGS["en-US"])
    title = copy.get("rbi_preparing_title") or "Preparing a safe browser…"
    body = copy.get("rbi_preparing_body") or "Amastan is opening an isolated browser for this site."
    error_text = copy.get("rbi_error") or "Could not start isolated browser."
    esc = lambda s: (s or "").replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
    csp = preparing_page_csp(nonce, poll_url)
    return f"""<!DOCTYPE html>
<html lang="{esc(copy.get('lang') or 'en')}" dir="{esc(copy.get('dir') or 'ltr')}">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <meta http-equiv="Content-Security-Policy" content="{esc(csp)}"/>
  <meta name="referrer" content="no-referrer"/>
  <title>{esc(title)} — Amastan</title>
  <style nonce="{esc(nonce)}">
    body {{ font-family: system-ui, sans-serif; margin: 0; padding: 2rem; background: #0b1220; color: #e2e8f0; }}
    .card {{ max-width: 36rem; margin: 0 auto; padding: 1.75rem 2rem; border-radius: 14px;
      background: linear-gradient(145deg, #152238, #1a2744); border: 1px solid #2d3f5c; }}
    .badge {{ display: inline-block; font-size: 0.7rem; font-weight: 700; letter-spacing: 0.08em;
      text-transform: uppercase; color: #5eead4; border: 1px solid #14b8a6; border-radius: 999px;
      padding: 0.2rem 0.65rem; margin-bottom: 0.75rem; }}
    h1 {{ font-size: 1.15rem; margin: 0 0 0.75rem; }}
    p {{ color: #94a3b8; font-size: 0.95rem; }}
    .err {{ color: #fca5a5; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">Amastan</div>
    <h1 id="rbi-prep-title">{esc(title)}</h1>
    <p id="rbi-prep-body">{esc(body)}</p>
    <p class="err" id="rbi-prep-err" hidden></p>
  </div>
  <script nonce="{esc(nonce)}">
  (function() {{
    var poll = {_inline_json(poll_url)};
    var token = {_inline_json(poll_token or "")};
    var header = {_inline_json(RBI_POLL_TOKEN_HEADER)};
    var errorText = {_inline_json(error_text)};
    var maxFailures = {int(_PREPARING_MAX_FAILURES)};
    var failures = 0;
    var err = document.getElementById("rbi-prep-err");
    function stop(text) {{
      err.hidden = false;
      err.textContent = (typeof text === "string" && text) ? text : errorText;
    }}
    function retry() {{
      failures += 1;
      if (failures >= maxFailures) {{ stop(errorText); return; }}
      setTimeout(tick, 1200);
    }}
    function tick() {{
      var headers = {{ "Accept": "application/json" }};
      if (token) {{ headers[header] = token; }}
      fetch(poll, {{ credentials: "omit", cache: "no-store", headers: headers }})
        .then(function(r) {{
          if (r.status === 404) {{ stop(errorText); return; }}
          if (!r.ok) {{ retry(); return; }}
          return r.json().then(function(d) {{
            d = d || {{}};
            failures = 0;
            if (d.status === "ready") {{
              if (d.connect_url) {{ window.location.replace(d.connect_url); return; }}
              stop(errorText);
              return;
            }}
            if (d.status === "cancelled" || d.status === "failed") {{ stop(d.message); return; }}
            setTimeout(tick, 800);
          }});
        }})
        .catch(function() {{ retry(); }});
    }}
    tick();
  }})();
  </script>
</body>
</html>"""


def _launch_redis_key(launch_id: str) -> str:
    return f"{_LAUNCH_PREFIX}{launch_id}"


# Kept in their own keys (written atomically, never by a read-modify-write of the document) and
# shown in the document by _launch_store_get.
_LAUNCH_OVERLAY_FIELDS = ("last_poll_at", "ticket_redeemed")


async def _launch_store_set(launch_id: str, payload: dict[str, Any], *, ttl: int = _LAUNCH_TTL_SEC) -> None:
    """Write the launch document. Only ``begin_saas_rbi_launch`` and its runner write it."""
    r = getattr(database, "redis_client", None)
    if r is None:
        return
    doc = {k: v for k, v in payload.items() if k not in _LAUNCH_OVERLAY_FIELDS}
    await r.setex(_launch_redis_key(launch_id), ttl, json.dumps(doc, separators=(",", ":")))


def _as_text(raw: Any) -> str:
    if isinstance(raw, (bytes, bytearray)):
        return raw.decode("utf-8", "replace")
    return str(raw) if raw is not None else ""


async def _launch_arm_value(launch_id: str) -> str:
    r = getattr(database, "redis_client", None)
    if r is None:
        return ""
    return _as_text(await r.get(f"{_LAUNCH_ARM_PREFIX}{launch_id}"))


async def _launch_arm(launch_id: str, value: str) -> bool:
    """SET NX of the arm key: the requester's first poll (a time) or the idle cancel; first wins."""
    r = getattr(database, "redis_client", None)
    if r is None:
        return False
    return bool(await r.set(f"{_LAUNCH_ARM_PREFIX}{launch_id}", value, nx=True, ex=_LAUNCH_TTL_SEC))


async def _launch_store_get(launch_id: str) -> dict[str, Any] | None:
    r = getattr(database, "redis_client", None)
    if r is None:
        return None
    raw = await r.get(_launch_redis_key(launch_id))
    if not raw:
        return None
    try:
        doc = json.loads(_as_text(raw))
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(doc, dict):
        return None
    arm = await _launch_arm_value(launch_id)
    try:
        doc["last_poll_at"] = float(arm) if arm and arm != _ARM_CANCELLED else None
    except ValueError:
        doc["last_poll_at"] = None
    doc["ticket_redeemed"] = bool(await r.get(f"{_LAUNCH_REDEEMED_PREFIX}{launch_id}"))
    return doc


async def _launch_ticket_set(launch_id: str, connect_url: str, *, ttl: int = 180) -> None:
    r = getattr(database, "redis_client", None)
    if r is None:
        return
    await r.set(f"{_LAUNCH_TICKET_PREFIX}{launch_id}", connect_url, ex=ttl)


async def _launch_ticket_redeem(launch_id: str) -> str | None:
    """Take the ticket in one atomic GETDEL: of any number of concurrent polls, one gets it."""
    r = getattr(database, "redis_client", None)
    if r is None:
        return None
    raw = await r.getdel(f"{_LAUNCH_TICKET_PREFIX}{launch_id}")
    if not raw:
        return None
    ticket = _as_text(raw) or None
    if ticket:
        try:
            await r.set(f"{_LAUNCH_REDEEMED_PREFIX}{launch_id}", "1", ex=_LAUNCH_TTL_SEC)
        except Exception:  # noqa: BLE001 — the ticket is already taken; the flag is informative
            logger.warning("rbi launch %s: could not mark ticket redeemed", launch_id, exc_info=True)
    return ticket


def _user_launch_lock(key: str) -> asyncio.Lock:
    lock = _launch_locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _launch_locks[key] = lock
    return lock


async def begin_saas_rbi_launch(
    *,
    url: str,
    user_id: str,
    tenant_id: str = "global",
    client_ip: str | None = None,
    decided_by: str | None = None,
    create: Callable[[], Awaitable[dict[str, Any]]] | None = None,
    locale: str | None = None,
) -> dict[str, Any]:
    """F-029: return a Preparing page at once; create the Goblin session in the background.

    ``create`` makes the session once the requester polls (default: the SaaS / classify path,
    ``create_or_reuse_saas_rbi_session``; the block-page button passes its own). ``locale`` is the
    requester's language (default: the ``Accept-Language`` of the request being answered).
    A supplied ``create`` enforces capacity itself (it may reuse the person's own session).
    """
    max_sessions = rbi_engine.rbi_max_sessions()
    active = await count_active_sessions_soft()
    if create is None and capacity_exhausted(active):
        return {
            "status": "capacity_full",
            "active": active,
            "max_sessions": max_sessions,
            "reason": "max_sessions",
        }
    if not await is_rbi_available():
        return {
            "status": "create_failed",
            "active": active,
            "max_sessions": max_sessions,
        }

    if _poll_signing_key() is None:
        # P2: no secret material, no poll token, no launch (refusal logged once).
        return {
            "status": "create_failed",
            "reason": "poll_key_unavailable",
            "active": active,
            "max_sessions": max_sessions,
        }

    from .block_page import _REQUEST_LANGUAGE
    from .block_page_i18n import pick_locale

    page_locale = pick_locale(locale if locale is not None else _REQUEST_LANGUAGE.get())
    launch_id = uuid.uuid4().hex
    device_id = ""
    ip = (client_ip or "").strip()
    if ip and ip not in ("127.0.0.1", "::1"):
        try:
            from .policy.source_identity import resolve_source

            binding = await resolve_source((tenant_id or "global").strip() or "global", ip)
            if binding and (binding.device_id or "").strip():
                device_id = binding.device_id.strip()
        except Exception:  # noqa: BLE001
            logger.debug("rbi launch device lookup skipped", exc_info=True)
    poll_token = mint_rbi_poll_token(
        launch_id=launch_id,
        user_id=user_id,
        client_ip=client_ip,
        device_id=device_id or None,
    )
    # One origin per box (r4 ruling b): the page and its poll on https://<data>:8443 when the data
    # TLS listener exists, else on the plain appeal base (:80).
    page_base = public_appeal_base_url(for_form=True)
    path = f"/appeal/rbi/launch/{launch_id}"
    # P0: the proxy filter answers RBI with 302 to redirect_url and ignores block_html, so the
    # Preparing page GET (only that route) reads the token from this query. Residual risk the
    # CTO accepted for batch 1: an observer on the requester's own IP who sees this URL could
    # redeem first. Batch 2 removes the URL token.
    redirect = f"{page_base}{path}" if page_base else path
    redirect = f"{redirect}?{urlencode({'poll_token': poll_token})}"
    poll = f"{page_base}{path}/status" if page_base else f"{path}/status"
    html = preparing_safe_browser_html(
        launch_id=launch_id, poll_url=poll, poll_token=poll_token, locale=page_locale
    )
    now = datetime.now(timezone.utc).timestamp()
    await _launch_store_set(
        launch_id,
        {
            "status": "preparing",
            "url": url,
            "user_id": user_id,
            "tenant_id": tenant_id,
            "client_ip": client_ip,
            "device_id": device_id or None,
            "decided_by": decided_by,
            "locale": page_locale,
            "created_at": now,
            "session_id": None,
            "connect_url": None,
        },
    )

    async def _default_create() -> dict[str, Any]:
        return await create_or_reuse_saas_rbi_session(
            url=url,
            user_id=user_id,
            tenant_id=tenant_id,
            client_ip=client_ip,
            decided_by=decided_by,
        )

    make_session = create or _default_create

    async def _armed() -> bool:
        """Wait for the requester's first poll; at the idle deadline claim the arm key for the
        cancel. Both are one SET NX on the same key, so a late poll and the cancel cannot both win."""
        idle = float(RBI_LAUNCH_IDLE_CANCEL_SEC)
        deadline = datetime.now(timezone.utc).timestamp() + idle
        while datetime.now(timezone.utc).timestamp() < deadline:
            # One read per tick: the arm key (the document outlives the idle window).
            arm = await _launch_arm_value(launch_id)
            if arm == _ARM_CANCELLED:
                return False
            if arm:
                return True
            await asyncio.sleep(min(0.05, idle / 4))
        if not await _launch_arm(launch_id, _ARM_CANCELLED):
            return await _launch_arm_value(launch_id) not in ("", _ARM_CANCELLED)
        st = await _launch_store_get(launch_id) or {}
        st["status"] = "cancelled"
        st["message"] = "Launch cancelled: nobody opened the safe browser page."
        await _launch_store_set(launch_id, st)
        return False

    async def _runner() -> None:
        lock_key = f"{tenant_id}:{(user_id or '').strip() or 'anonymous'}"
        async with _user_launch_lock(lock_key):
            try:
                if not await _armed():
                    return
                handoff = await make_session()
                st = await _launch_store_get(launch_id) or {}
                if handoff.get("status") in ("ok", "reuse") and handoff.get("connect_url"):
                    # Ticket first (own key, redeemed by GETDEL), then the visible status. The
                    # ticket has this one channel (r4 ruling g): it is not copied for the agent.
                    await _launch_ticket_set(launch_id, str(handoff["connect_url"]))
                    st.update(
                        {
                            "status": "ready",
                            "connect_url": None,
                            "session_id": handoff.get("rbi_session_id") or handoff.get("kasm_id"),
                            "reused": bool(handoff.get("reused")),
                        }
                    )
                    await _launch_store_set(launch_id, st)
                    return
                st.update(
                    {
                        "status": "failed",
                        "message": "Could not start isolated browser. Try again or submit an appeal.",
                        "handoff_status": handoff.get("status"),
                    }
                )
                await _launch_store_set(launch_id, st)
            except Exception:  # noqa: BLE001
                logger.warning("async RBI launch failed id=%s", launch_id, exc_info=True)
                st = await _launch_store_get(launch_id) or {}
                st.update({"status": "failed", "message": "Could not start isolated browser."})
                await _launch_store_set(launch_id, st)

    task = asyncio.create_task(_runner(), name=f"rbi_launch_{launch_id}")
    _launch_tasks[launch_id] = task
    return {
        "status": "preparing",
        "launch_id": launch_id,
        "poll_token": poll_token,
        "redirect_url": redirect,
        "preparing_html": html,
        "connect_url": redirect,
        "engine": "goblin",
        "active": await count_active_sessions_soft(),
        "max_sessions": rbi_engine.rbi_max_sessions(),
    }


async def saas_rbi_launch_status(
    launch_id: str,
    *,
    poll_token: str | None = None,
    client_ip: str | None = None,
) -> dict[str, Any] | None:
    """Status poll of the Preparing page (F-029). ``None`` when the launch is unknown.

    ``authorized`` is False when the signed poll token does not prove the caller is the requester:
    such a poll neither arms the create nor redeems the ticket (the route answers it with the same
    404 as an unknown launch). A poll never writes the launch document (r4 P4): arming is one
    SET NX, the ticket one GETDEL, the redeemed flag its own key.
    """
    lid = (launch_id or "").strip()
    if not lid:
        return None
    st = await _launch_store_get(lid)
    if not st:
        return None
    ok = verify_rbi_poll_token(
        poll_token,
        launch_id=lid,
        user_id=str(st.get("user_id") or ""),
        client_ip=st.get("client_ip"),
        device_id=st.get("device_id"),
        request_client_ip=client_ip,
    )
    if not ok:
        return {
            "status": "preparing",
            "connect_url": None,
            "message": None,
            "launch_id": lid,
            "authorized": False,
        }

    status_now = str(st.get("status") or "preparing")
    if status_now == "preparing":
        # First requester poll arms the create, unless the idle cancel claimed the key first.
        await _launch_arm(lid, str(datetime.now(timezone.utc).timestamp()))
        if await _launch_arm_value(lid) == _ARM_CANCELLED:
            status_now = "cancelled"
    # P3: redeem-once is one atomic Redis GETDEL on the ticket key.
    ticket = await _launch_ticket_redeem(lid)
    if ticket:
        status_now = "ready"
    message = st.get("message")
    if status_now == "cancelled" and not message:
        message = "Launch cancelled: nobody opened the safe browser page."
    return {
        "status": status_now,
        "connect_url": ticket,
        "message": message,
        "launch_id": lid,
        "authorized": True,
    }


async def destroy_tracked_rbi_session(
    kasm_id: str,
    *,
    reason: str = "admin",
) -> dict[str, Any]:
    """Destroy a tracked session (``kasm_id`` field name deprecated)."""
    require_rbi_collection()
    kid = (kasm_id or "").strip()
    if not kid:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="session id required")

    doc = await database.rbi_sessions_collection.find_one(
        {"$or": [{"kasm_id": kid}, {"rbi_session_id": kid}]}
    )
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="session not found")
    if doc.get("status") != "active":
        return {"status": "destroyed", "kasm_id": kid, "idempotent": True}

    ok = await destroy_rbi_session(kid)
    now = datetime.now(timezone.utc)
    sid = doc.get("rbi_session_id") or doc.get("kasm_id")
    await database.rbi_sessions_collection.update_one(
        {"rbi_session_id": sid, "status": "active"},
        {"$set": {"status": "destroyed", "destroyed_at": now, "destroy_reason": reason}},
    )
    return {"status": "destroyed", "kasm_id": kid, "rbi_destroy_ok": ok}