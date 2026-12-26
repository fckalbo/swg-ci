"""Pilot connector device registry and enrollment codes."""

from __future__ import annotations

import hashlib
import logging
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from prometheus_client import Counter

from .. import config, database
from ..licensing.store import resolve_license_context
from ..redis_call import RedisUnavailableError, redis_call
from ..util.timezone import utc_aware, utc_now
from .hostname_match import normalize_hostname

ARCHIVE_STATUSES = frozenset({"revoked", "replaced", "inactive"})
LIST_STATUSES = frozenset({"live", "archive", "all"})

logger = logging.getLogger(__name__)

ENDPOINTS_COLLECTION = "pilot_endpoints"
CODES_COLLECTION = "pilot_enrollment_codes"
_ENROLL_RL_PREFIX = "pilot_enroll_rl:"

swg_pilot_enroll_auth_failures_total = Counter(
    "swg_pilot_enroll_auth_failures_total",
    "Pilot enroll requests refused for a bad, expired or unusable code",
)
_enroll_auth_failures = 0
_in_process_enroll_hits: dict[str, list[float]] = {}
# Upper bound on addresses remembered by the Redis-down limiter (one short list each).
_IN_PROCESS_ENROLL_MAX_ADDRESSES = 4096
_in_process_enroll_lock = threading.Lock()


def enroll_auth_failures_total() -> int:
    return _enroll_auth_failures


def record_enroll_auth_failure(*, reason: str, hostname: str | None = None) -> None:
    global _enroll_auth_failures
    _enroll_auth_failures += 1
    try:
        swg_pilot_enroll_auth_failures_total.inc()
    except Exception:  # noqa: BLE001
        pass
    # The hostname comes from an unauthenticated body: %r keeps control characters from
    # starting a second log line.
    logger.warning(
        "pilot enroll code refused reason=%s hostname=%r",
        reason,
        (hostname or "")[:255],
    )


def _reset_in_process_enroll_limiter_for_tests() -> None:
    with _in_process_enroll_lock:
        _in_process_enroll_hits.clear()


def _endpoints_coll():
    return database.authenticated_collection(ENDPOINTS_COLLECTION)


def _codes_coll():
    return database.authenticated_collection(CODES_COLLECTION)


def _hash_code(raw: str) -> str:
    return hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()


async def count_active_endpoints(*, tenant_id: str = "global") -> int:
    """Count seats consuming ``max_endpoints`` (active + recent heartbeat)."""
    coll = _endpoints_coll()
    if coll is None:
        return 0
    stale_cutoff = utc_now() - timedelta(days=config.PILOT_STALE_HEARTBEAT_DAYS)
    try:
        return await coll.count_documents(
            {
                "tenant_id": tenant_id,
                "status": "active",
                "last_heartbeat": {"$gte": stale_cutoff},
            }
        )
    except Exception:
        logger.warning("Failed to count pilot endpoints", exc_info=True)
        return 0


def stale_heartbeat_cutoff(now: datetime | None = None) -> datetime:
    """Heartbeat older than this is stale (default ``PILOT_STALE_HEARTBEAT_DAYS``)."""
    when = utc_aware(now) or utc_now()
    return when - timedelta(days=config.PILOT_STALE_HEARTBEAT_DAYS)


def endpoint_is_live(doc: dict[str, Any] | None, *, stale_cutoff: datetime | None = None) -> bool:
    """True when the row is ``active`` and the heartbeat is still inside the seat window."""
    if not doc:
        return False
    from .license_view import endpoint_consumes_seat

    cutoff = stale_cutoff or stale_heartbeat_cutoff()
    return endpoint_consumes_seat(doc, stale_cutoff=cutoff)


def list_endpoints_query(*, tenant_id: str, status: str = "all") -> dict[str, Any]:
    """Mongo filter for Live / Archive / all. Unknown ``status`` raises ``ValueError``."""
    kind = (status or "all").strip().lower()
    if kind not in LIST_STATUSES:
        raise ValueError("status must be live, archive, or all")
    if kind == "all":
        return {"tenant_id": tenant_id}
    cutoff = stale_heartbeat_cutoff()
    if kind == "live":
        return {
            "tenant_id": tenant_id,
            "status": "active",
            "last_heartbeat": {"$gte": cutoff},
        }
    return {
        "tenant_id": tenant_id,
        "$or": [
            {"status": {"$in": list(ARCHIVE_STATUSES)}},
            {"status": "active", "last_heartbeat": {"$lt": cutoff}},
        ],
    }


async def sweep_stale_endpoints() -> int:
    """Mark devices inactive when heartbeat is older than stale threshold."""
    coll = _endpoints_coll()
    if coll is None:
        return 0
    stale_cutoff = stale_heartbeat_cutoff()
    try:
        result = await coll.update_many(
            {"status": "active", "last_heartbeat": {"$lt": stale_cutoff}},
            {"$set": {"status": "inactive", "updated_at": utc_now()}},
        )
        return int(result.modified_count)
    except Exception:
        logger.warning("Pilot endpoint stale sweep failed", exc_info=True)
        return 0


async def replace_active_hostname_siblings(
    *,
    tenant_id: str,
    hostname: str,
    keep_device_id: str | None = None,
) -> list[str]:
    """Soft-replace other *active* rows that share the normalized hostname.

    Empty / whitespace hostnames never match. Already revoked / inactive /
    replaced rows are left alone. Returns the replaced ``device_id`` list.
    """
    key = normalize_hostname(hostname)
    if not key:
        return []
    coll = _endpoints_coll()
    if coll is None:
        return []
    now = utc_now()
    replaced: list[str] = []
    try:
        cursor = coll.find({"tenant_id": tenant_id, "status": "active"})
        async for doc in cursor:
            device_id = str(doc.get("device_id") or "")
            if not device_id:
                continue
            if keep_device_id and device_id == keep_device_id:
                continue
            if normalize_hostname(str(doc.get("hostname") or "")) != key:
                continue
            result = await coll.update_one(
                {"device_id": device_id, "tenant_id": tenant_id, "status": "active"},
                {
                    "$set": {
                        "status": "replaced",
                        "replaced_by": keep_device_id or "",
                        "replaced_at": now,
                        "replace_reason": "hostname_reenroll",
                        "updated_at": now,
                    }
                },
            )
            if int(getattr(result, "modified_count", 0) or 0) > 0:
                replaced.append(device_id)
                logger.info(
                    "pilot endpoint replaced hostname=%s device_id=%s keep=%s",
                    key,
                    device_id,
                    keep_device_id or "",
                )
    except Exception:
        logger.warning("Pilot hostname sibling replace failed", exc_info=True)
    return replaced


async def create_enrollment_code(
    *,
    tenant_id: str,
    ttl_minutes: int,
    max_uses: int,
    created_by: str,
) -> tuple[str, dict[str, Any]]:
    """Return plaintext code (once) and stored metadata."""
    coll = _codes_coll()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    raw_code = secrets.token_urlsafe(18)
    now = utc_now()
    doc = {
        "code_id": str(uuid.uuid4()),
        "code_hash": _hash_code(raw_code),
        "tenant_id": tenant_id,
        "max_uses": max(1, int(max_uses)),
        "uses": 0,
        "expires_at": now + timedelta(minutes=max(1, int(ttl_minutes))),
        "revoked": False,
        "created_at": now,
        "created_by": created_by,
    }
    await coll.insert_one(doc)
    return raw_code, {k: v for k, v in doc.items() if k != "code_hash"}


async def revoke_enrollment_code(code_id: str) -> bool:
    """Revoke an enrolment code. Already-revoked codes succeed (idempotent cancel)."""
    coll = _codes_coll()
    if coll is None:
        return False
    result = await coll.update_one(
        {"code_id": code_id},
        {"$set": {"revoked": True, "revoked_at": utc_now()}},
    )
    # matched_count: document exists (live or already revoked). modified_count is 0 when
    # the code was already revoked — still success so a second Cancel is not 404.
    return int(getattr(result, "matched_count", 0) or 0) > 0


async def assert_enrollment_code_usable(raw_code: str, tenant_id: str = "global") -> dict[str, Any]:
    """Check the code is present, unrevoked, unexpired and still has uses — without consuming it.

    Raises ``ValueError`` when the caller is not authorised by a good code. Call this
    **before** any admin-trail ``started`` row so a wrong guess cannot write the trail.
    """
    coll = _codes_coll()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    code_hash = _hash_code(raw_code)
    now = utc_now()
    doc = await coll.find_one({"code_hash": code_hash, "revoked": False})
    if not doc:
        raise ValueError("invalid or expired enrollment code")
    expires_at = utc_aware(doc.get("expires_at"))
    if expires_at and expires_at < now:
        raise ValueError("invalid or expired enrollment code")
    uses = int(doc.get("uses") or 0)
    max_uses = int(doc.get("max_uses") or 1)
    if uses >= max_uses:
        raise ValueError("invalid or expired enrollment code")
    # Exactly the expression enroll_device uses, so the pre-check and the real consumption agree.
    if doc.get("tenant_id") not in (tenant_id, "global"):
        raise ValueError("enrollment code tenant mismatch")
    return doc


async def _consume_enrollment_code(raw_code: str) -> dict[str, Any] | None:
    coll = _codes_coll()
    if coll is None:
        return None
    code_hash = _hash_code(raw_code)
    now = utc_now()
    doc = await coll.find_one({"code_hash": code_hash, "revoked": False})
    if not doc:
        return None
    expires_at = utc_aware(doc.get("expires_at"))
    if expires_at and expires_at < now:
        return None
    # Atomic claim (P7): with many PCs enrolling at once (GPO), read-then-$inc let more PCs in
    # than max_uses. The filter makes the increment fail once the last use is taken.
    claimed = await coll.find_one_and_update(
        {"_id": doc["_id"], "revoked": False, "$expr": {"$lt": [{"$ifNull": ["$uses", 0]}, "$max_uses"]}},
        {"$inc": {"uses": 1}},
    )
    return claimed


def _enforce_in_process_enroll_rate_limit(client_ip: str, limit: int) -> None:
    """Fallback when Redis is unavailable: per-process sliding hour window (fail closed on flood)."""
    now = time.monotonic()
    key = client_ip or "unknown"
    window = 3600.0
    with _in_process_enroll_lock:
        if key not in _in_process_enroll_hits and len(_in_process_enroll_hits) >= _IN_PROCESS_ENROLL_MAX_ADDRESSES:
            # Forget addresses whose window has passed; if the table is still full, refuse the
            # new address: that many distinct callers within the hour is a flood, and the table
            # must not grow with the number of source addresses.
            for stale in [
                k for k, ts in _in_process_enroll_hits.items() if not ts or now - ts[-1] >= window
            ]:
                del _in_process_enroll_hits[stale]
            if len(_in_process_enroll_hits) >= _IN_PROCESS_ENROLL_MAX_ADDRESSES:
                raise PermissionError("enrollment rate limit exceeded")
        hits = [t for t in _in_process_enroll_hits.get(key, []) if now - t < window]
        if len(hits) >= limit:
            _in_process_enroll_hits[key] = hits
            raise PermissionError("enrollment rate limit exceeded")
        hits.append(now)
        _in_process_enroll_hits[key] = hits


def _enroll_limit_without_redis() -> int:
    """Stricter per-process share when Redis is down (F-151): full limit ÷ worker count."""
    full = int(config.PILOT_ENROLL_RATE_LIMIT_PER_HOUR)
    workers = max(1, int(getattr(config, "GUNICORN_WORKERS", 1) or 1))
    return max(1, full // workers)


async def enforce_enroll_rate_limit(client_ip: str) -> None:
    """Raise PermissionError when enroll rate limit exceeded.

    Uses Redis when available. When Redis is unavailable a stricter per-process share of the
    limit is enforced in-process (full limit divided by GUNICORN_WORKERS) and logged.
    """
    limit = config.PILOT_ENROLL_RATE_LIMIT_PER_HOUR
    if limit <= 0:
        return
    if database.redis_client is None:
        shared = _enroll_limit_without_redis()
        logger.warning(
            "Pilot enroll Redis unavailable; using stricter in-process shared limit %s "
            "(per-hour %s / GUNICORN_WORKERS %s)",
            shared,
            limit,
            max(1, int(getattr(config, "GUNICORN_WORKERS", 1) or 1)),
        )
        _enforce_in_process_enroll_rate_limit(client_ip, shared)
        return
    key = f"{_ENROLL_RL_PREFIX}{client_ip or 'unknown'}"
    try:
        count = await database.redis_client.incr(key)
        if count == 1:
            await database.redis_client.expire(key, 3600)
        if count > limit:
            raise PermissionError("enrollment rate limit exceeded")
    except PermissionError:
        raise
    except Exception:
        shared = _enroll_limit_without_redis()
        logger.warning(
            "Pilot enroll Redis rate limit check failed; using stricter in-process shared limit %s",
            shared,
            exc_info=True,
        )
        _enforce_in_process_enroll_rate_limit(client_ip, shared)


async def enroll_device(
    *,
    raw_code: str,
    hostname: str,
    os_name: str,
    tenant_id: str = "global",
) -> dict[str, Any]:
    """Validate code, replace same-hostname siblings, enforce seat cap, register device."""
    await sweep_stale_endpoints()
    code_doc = await _consume_enrollment_code(raw_code)
    if not code_doc:
        raise ValueError("invalid or expired enrollment code")
    if code_doc.get("tenant_id") not in (tenant_id, "global"):
        raise ValueError("enrollment code tenant mismatch")

    # Mint the id first so sibling replace can set replaced_by and free the seat
    # before the cap check (same-hostname re-enroll must work at max_endpoints).
    device_id = str(uuid.uuid4())
    replaced = await replace_active_hostname_siblings(
        tenant_id=tenant_id,
        hostname=hostname,
        keep_device_id=device_id,
    )
    if replaced:
        logger.info(
            "pilot enroll hostname_reenroll hostname=%s keep=%s replaced=%s",
            normalize_hostname(hostname),
            device_id,
            replaced,
        )

    ctx = await resolve_license_context()
    max_endpoints = int(ctx.payload.max_endpoints) if ctx.payload else 50
    active = await count_active_endpoints(tenant_id=tenant_id)
    if active >= max_endpoints:
        raise PermissionError("endpoint seat limit reached")

    # Named-seat cap (OSS sku-25 = 25): admin users + endpoints share max_users.
    try:
        from ..licensing.seats import assert_seat_available

        await assert_seat_available(tenant_id=tenant_id)
    except PermissionError:
        raise

    coll = _endpoints_coll()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    now = utc_now()
    doc = {
        "device_id": device_id,
        "tenant_id": tenant_id,
        "hostname": hostname[:255],
        "os": os_name[:64],
        "enrolled_at": now,
        "last_heartbeat": now,
        "status": "active",
        "seat_license_valid": True,
        "enrollment_code_id": code_doc.get("code_id"),
        "token_gen": 0,
    }
    await coll.insert_one(doc)
    return doc


async def record_heartbeat(
    *,
    device_id: str,
    tenant_id: str,
    seat_license_valid: bool = True,
    telemetry: dict[str, Any] | None = None,
    last_ip: str | None = None,
    hostname: str | None = None,
    os_user: str | None = None,
    activity: dict[str, Any] | None = None,
) -> bool:
    """``activity``: W7 AS-1 endpoint activity fields to set; a ``None`` value unsets that field."""
    coll = _endpoints_coll()
    if coll is None:
        return False
    now = utc_now()
    existing = await coll.find_one({"device_id": device_id, "tenant_id": tenant_id}) or {}
    fields: dict[str, Any] = {
        "last_heartbeat": now,
        "updated_at": now,
        "seat_license_valid": seat_license_valid,
    }
    ip = (last_ip or "").strip()
    if ip and ip.lower() != "unknown":
        fields["last_ip"] = ip[:64]
    hn_in = (hostname or "").strip()
    ou_in = (os_user or "").strip()
    if hn_in:
        fields["hostname"] = hn_in[:255]
    if ou_in:
        fields["os_user"] = ou_in[:128]
    if telemetry:
        # Merge lightweight telemetry; recompute protection_state when possible
        merged_telem = dict(existing.get("telemetry") or {})
        merged_telem.update(telemetry)
        merged_telem["updated_at"] = now
        fields["telemetry"] = merged_telem
        if telemetry.get("os"):
            fields["os"] = str(telemetry["os"])[:64]
        if telemetry.get("installed_browsers") is not None:
            fields["installed_browsers"] = telemetry["installed_browsers"]
        try:
            from .protection import compute_protection_state

            merged = {**existing, **fields}
            fields["protection_state"] = compute_protection_state(merged)
        except Exception:
            logger.debug("protection_state compute skipped", exc_info=True)
    update: dict[str, Any] = {"$set": fields}
    if activity:
        # Unset only what is stored: today's agents keep today's plain $set.
        unset = {k: "" for k, v in activity.items() if v is None and k.startswith("activity_") and k in existing}
        fields.update({k: v for k, v in activity.items() if v is not None and k.startswith("activity_")})
        if unset:
            update["$unset"] = unset
    result = await coll.update_one(
        {"device_id": device_id, "tenant_id": tenant_id, "status": "active"},
        update,
    )
    ok = result.modified_count > 0
    if ok and ip:
        try:
            from ..policy.source_identity import SourceBinding, remember_source

            await remember_source(
                tenant_id,
                ip,
                SourceBinding(
                    device_id=device_id,
                    hostname=hn_in or str(existing.get("hostname") or "").strip(),
                    os_user=ou_in or str(existing.get("os_user") or "").strip(),
                    client_ip=ip,
                ),
            )
        except Exception:
            logger.debug("source_by_ip update skipped for %s", device_id, exc_info=True)
    return ok


async def mark_seat_license_invalid(*, device_id: str, tenant_id: str) -> None:
    coll = _endpoints_coll()
    if coll is None:
        return
    try:
        await coll.update_one(
            {"device_id": device_id, "tenant_id": tenant_id},
            {"$set": {"seat_license_valid": False, "updated_at": utc_now()}},
        )
    except Exception:
        logger.warning("Failed to mark seat_license_valid=false for %s", device_id, exc_info=True)


async def list_endpoints(
    *,
    tenant_id: str,
    skip: int = 0,
    limit: int = 100,
    status: str = "all",
) -> list[dict[str, Any]]:
    """List endpoints. ``status`` is live | archive | all (default all for internal callers)."""
    coll = _endpoints_coll()
    if coll is None:
        return []
    query = list_endpoints_query(tenant_id=tenant_id, status=status)
    cursor = coll.find(query).sort("last_heartbeat", -1).skip(skip).limit(limit)
    rows: list[dict[str, Any]] = []
    async for doc in cursor:
        doc.pop("_id", None)
        rows.append(doc)
    return rows


async def revoke_device(*, device_id: str, tenant_id: str) -> bool:
    coll = _endpoints_coll()
    if coll is None:
        return False
    result = await coll.update_one(
        {"device_id": device_id, "tenant_id": tenant_id},
        {"$set": {"status": "revoked", "updated_at": utc_now()}},
    )
    return result.modified_count > 0


async def delete_device(*, device_id: str, tenant_id: str) -> bool:
    """Hard-remove an archive row. Raises ``LookupError`` / ``PermissionError``."""
    deleted = await delete_devices(device_ids=[device_id], tenant_id=tenant_id)
    return deleted > 0


async def delete_devices(*, device_ids: list[str], tenant_id: str) -> int:
    """Hard-remove archive rows. Empty → ``ValueError``; any live → ``PermissionError``.

    Missing ids → ``LookupError``. The batch is all-or-nothing (no partial wipe).
    """
    ids = [str(x).strip() for x in device_ids if str(x).strip()]
    if not ids:
        raise ValueError("empty device_ids")
    coll = _endpoints_coll()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    cutoff = stale_heartbeat_cutoff()
    live: list[str] = []
    missing: list[str] = []
    for did in ids:
        doc = await get_endpoint(device_id=did, tenant_id=tenant_id)
        if not doc:
            missing.append(did)
            continue
        if endpoint_is_live(doc, stale_cutoff=cutoff):
            live.append(did)
    if live:
        raise PermissionError("cannot delete a live device; revoke first")
    if missing:
        raise LookupError("device not found")
    result = await coll.delete_many({"tenant_id": tenant_id, "device_id": {"$in": ids}})
    return int(getattr(result, "deleted_count", 0) or 0)


async def get_endpoint(*, device_id: str, tenant_id: str) -> dict[str, Any] | None:
    coll = _endpoints_coll()
    if coll is None:
        return None
    doc = await coll.find_one({"device_id": device_id, "tenant_id": tenant_id})
    if not doc:
        return None
    doc.pop("_id", None)
    return doc


def claim_token_gen(claims: dict[str, Any]) -> int:
    """Missing ``gen`` (Wave A WIN11 tokens) is generation 0."""
    if "gen" not in claims or claims.get("gen") is None:
        return 0
    return int(claims["gen"])


def token_gen_accepted(
    claims: dict[str, Any],
    doc: dict[str, Any],
    *,
    now: datetime | None = None,
) -> bool:
    """Accept current ``token_gen`` or previous gen inside the grace window."""
    try:
        claim_gen = claim_token_gen(claims)
    except (TypeError, ValueError):
        return False
    current = int(doc.get("token_gen") or 0)
    if claim_gen == current:
        return True
    prev = doc.get("prev_token_gen")
    if prev is None:
        return False
    try:
        if claim_gen != int(prev):
            return False
    except (TypeError, ValueError):
        return False
    exp = utc_aware(doc.get("prev_token_gen_expires"))
    if exp is None:
        return False
    when = utc_aware(now) or utc_now()
    return when < exp


async def rotate_token_gen(*, device_id: str, tenant_id: str) -> int:
    """Bump ``token_gen`` and keep the previous generation valid for the grace window."""
    coll = _endpoints_coll()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    doc = await coll.find_one({"device_id": device_id, "tenant_id": tenant_id})
    if not doc:
        raise ValueError("device not found")
    now = utc_now()
    current = int(doc.get("token_gen") or 0)
    new_gen = current + 1
    grace = timedelta(seconds=int(config.PILOT_TOKEN_GEN_GRACE_SECONDS))
    await coll.update_one(
        {"device_id": device_id, "tenant_id": tenant_id},
        {
            "$set": {
                "token_gen": new_gen,
                "prev_token_gen": current,
                "prev_token_gen_expires": now + grace,
                "updated_at": now,
            }
        },
    )
    return new_gen


# --- W4-RO: refused enrolment records + enrolment-code list (new functions only) ---

REFUSALS_COLLECTION = "pilot_enroll_refusals"
ENROLL_REFUSAL_TTL_DAYS = 30
ENROLL_REFUSAL_ROW_CAP = 5000
ENROLL_REFUSAL_HOSTNAME_MAX = 64
_REFUSAL_REASONS = frozenset(
    {
        "bad_code",
        "expired_code",
        "revoked_code",
        "used_up_code",
        "no_seats",
        "rate_limited",
        "licence",
        "store_down",
    }
)


def _refusals_coll():
    return database.authenticated_collection(REFUSALS_COLLECTION)


def sanitize_refusal_hostname(value: str, *, max_len: int = ENROLL_REFUSAL_HOSTNAME_MAX) -> str:
    """Normalise, keep letters/digits/_/-, truncate. Unauthenticated input only."""
    key = normalize_hostname(value)
    cleaned = "".join(c for c in key if c.isalnum() or c in "-_")
    return cleaned[: max(1, int(max_len))]


def _hour_bucket(when: datetime) -> datetime:
    when = utc_aware(when) or utc_now()
    return when.replace(minute=0, second=0, microsecond=0)


async def classify_enrollment_refusal(
    *,
    raw_code: str | None,
    tenant_id: str = "global",
) -> tuple[str, str | None]:
    """Return (reason_class, code_id_or_None). Never returns the raw code or hash."""
    if not raw_code or not str(raw_code).strip():
        return "bad_code", None
    coll = _codes_coll()
    if coll is None:
        return "store_down", None
    try:
        doc = await coll.find_one({"code_hash": _hash_code(raw_code)})
    except Exception:
        logger.warning("enroll refusal classify failed", exc_info=True)
        return "store_down", None
    if not doc:
        return "bad_code", None
    code_id = str(doc.get("code_id") or "") or None
    if doc.get("revoked"):
        return "revoked_code", code_id
    now = utc_now()
    expires_at = utc_aware(doc.get("expires_at"))
    if expires_at and expires_at < now:
        return "expired_code", code_id
    uses = int(doc.get("uses") or 0)
    max_uses = int(doc.get("max_uses") or 1)
    if uses >= max_uses:
        return "used_up_code", code_id
    if doc.get("tenant_id") not in (tenant_id, "global"):
        return "bad_code", code_id
    return "bad_code", code_id


async def _prune_enroll_refusals(coll, *, tenant_id: str, now: datetime) -> None:
    ttl_cut = now - timedelta(days=ENROLL_REFUSAL_TTL_DAYS)
    try:
        await coll.delete_many(
            {
                "tenant_id": tenant_id,
                "$or": [
                    {"expires_at": {"$lt": now}},
                    {"ts": {"$lt": ttl_cut}},
                ],
            }
        )
    except Exception:
        logger.warning("enroll refusal TTL prune failed", exc_info=True)
        return
    try:
        n = await coll.count_documents({"tenant_id": tenant_id})
    except Exception:
        return
    if n <= ENROLL_REFUSAL_ROW_CAP:
        return
    overflow = n - ENROLL_REFUSAL_ROW_CAP
    try:
        oldest: list[dict[str, Any]] = []
        cursor = coll.find({"tenant_id": tenant_id}).sort("ts", 1).limit(overflow)
        async for doc in cursor:
            oldest.append(doc)
        ids = [d.get("_id") for d in oldest if d.get("_id") is not None]
        if ids:
            await coll.delete_many({"_id": {"$in": ids}})
    except Exception:
        logger.warning("enroll refusal row-cap prune failed", exc_info=True)


async def record_enroll_refusal(
    *,
    tenant_id: str = "global",
    reason: str | None = None,
    hostname: str | None = None,
    source_ip: str | None = None,
    raw_code: str | None = None,
    code_id: str | None = None,
) -> None:
    """Persist one bounded refusal row. Never stores the raw code or its hash."""
    coll = _refusals_coll()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    now = utc_now()
    host = sanitize_refusal_hostname(hostname or "")
    ip = (source_ip or "unknown").strip()[:64] or "unknown"
    resolved_code_id: str | None = code_id
    reason_class = (reason or "").strip()
    if reason_class not in _REFUSAL_REASONS:
        reason_class, classified_id = await classify_enrollment_refusal(
            raw_code=raw_code, tenant_id=tenant_id
        )
        if resolved_code_id is None:
            resolved_code_id = classified_id
    expires_at = now + timedelta(days=ENROLL_REFUSAL_TTL_DAYS)

    if reason_class == "rate_limited":
        window_start = _hour_bucket(now)
        filt = {
            "tenant_id": tenant_id,
            "reason": "rate_limited",
            "source_ip": ip,
            "window_start": window_start,
        }
        update = {
            "$inc": {"count": 1},
            "$set": {
                "ts": now,
                "hostname": host,
                "expires_at": expires_at,
            },
            "$setOnInsert": {
                "tenant_id": tenant_id,
                "reason": "rate_limited",
                "source_ip": ip,
                "window_start": window_start,
            },
        }
        # Unique index on (tenant_id, reason, source_ip, window_start): concurrent
        # upserts can still raise DuplicateKeyError; retry as a plain update.
        from pymongo.errors import DuplicateKeyError

        for attempt in range(5):
            try:
                await coll.update_one(filt, update, upsert=True)
                break
            except DuplicateKeyError:
                if attempt >= 4:
                    raise
                continue
    else:
        doc: dict[str, Any] = {
            "_id": str(uuid.uuid4()),
            "tenant_id": tenant_id,
            "ts": now,
            "reason": reason_class,
            "hostname": host,
            "source_ip": ip,
            "expires_at": expires_at,
        }
        if resolved_code_id:
            doc["code_id"] = str(resolved_code_id)[:64]
        # Never write code / code_hash / raw_code.
        await coll.insert_one(doc)

    await _prune_enroll_refusals(coll, tenant_id=tenant_id, now=now)


# --- W6-R: one admin-trail row per refused enrolment, rate-limited (founder ruling 2026-12-20, L3141) ---

# With Redis up: at most this many endpoint_enroll_refused rows a clock hour on the appliance (the count
# is shared in Redis), then one endpoint_enroll_refused_suppressed row for that hour, so a flood from many
# addresses adds at most 51 trail rows an hour. 50 is the smallest Business pack: a whole 50-PC roll-out
# with a wrong code is still one row per PC, a larger one leaves a readable sample.
# With Redis down (degraded, still bounded): each gunicorn worker process counts on its own, cap //
# GUNICORN_WORKERS rows plus one suppressed row a clock hour (at least one row), and so does each worker in
# every sidecar container. A container then adds at most GUNICORN_WORKERS x (max(1, 50 // GUNICORN_WORKERS)
# + 1) rows an hour (2 workers: 52; 6 workers: 54), an HA pair twice that, on top of the rows Redis allowed
# earlier in the hour; a restarted worker starts a fresh count. Every refusal stays in
# pilot_enroll_refusals and the metric.
ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR = 50
_REFUSAL_TRAIL_PAIR_PREFIX = "pilot_enroll_refused_trail:"
_REFUSAL_TRAIL_HOUR_PREFIX = "pilot_enroll_refused_trail_hour:"
_REFUSAL_TRAIL_PAIR_SECONDS = 3600
# Redis down: per-process memory. Pairs are kept only when a row is written, so the table holds at
# most two clock hours of rows (2 x (share + 1)); the hour count keeps the current hour only.
_in_process_refusal_trail_pairs: dict[str, float] = {}
_in_process_refusal_trail_hour: dict[str, int] = {}
_in_process_refusal_trail_lock = threading.Lock()


def _reset_in_process_refusal_trail_for_tests() -> None:
    with _in_process_refusal_trail_lock:
        _in_process_refusal_trail_pairs.clear()
        _in_process_refusal_trail_hour.clear()


def _refusal_trail_kind(n: int, cap: int) -> str | None:
    if n <= cap:
        return "row"
    return "suppressed" if n == cap + 1 else None


def _refusal_trail_slot_in_process(pair: str, hour: str, cap: int) -> str | None:
    now = time.monotonic()
    with _in_process_refusal_trail_lock:
        pairs = _in_process_refusal_trail_pairs
        for stale in [k for k, t in pairs.items() if now - t >= _REFUSAL_TRAIL_PAIR_SECONDS]:
            del pairs[stale]
        if pair in pairs:
            return None
        counts = _in_process_refusal_trail_hour
        for old in [h for h in counts if h != hour]:
            del counts[old]
        n = counts.get(hour, 0) + 1
        kind = _refusal_trail_kind(n, cap)
        if kind is None:
            return None
        counts[hour] = n
        pairs[pair] = now
        return kind


async def _refusal_trail_slot_redis(pair: str, hour: str, cap: int) -> str | None:
    client = database.redis_client
    if client is None:
        raise RedisUnavailableError("Redis client not initialized")
    pair_key = _REFUSAL_TRAIL_PAIR_PREFIX + pair
    if not await redis_call(client.set, pair_key, "1", nx=True, ex=_REFUSAL_TRAIL_PAIR_SECONDS):
        return None
    hour_key = _REFUSAL_TRAIL_HOUR_PREFIX + hour
    n = int(await redis_call(client.incr, hour_key))
    if n == 1:
        await redis_call(client.expire, hour_key, 2 * _REFUSAL_TRAIL_PAIR_SECONDS)
    return _refusal_trail_kind(n, cap)


async def refusal_trail_slot(*, source_ip: str | None, reason: str) -> dict[str, Any] | None:
    """May this refusal write an admin-trail row? None, or ``kind`` row | suppressed.

    One row per (source address, reason) per hour (Redis ``SET NX EX 3600``), at most
    ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR rows a clock hour, then one suppressed row. Redis down: the same
    rule in this process with its share of the cap (cap // GUNICORN_WORKERS, at least one), so the trail
    stays bounded per process; see the bound per container above ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR.
    """
    ip = (source_ip or "unknown").strip()[:64] or "unknown"
    pair = f"{reason}:{ip}"
    hour_start = _hour_bucket(utc_now())
    hour = hour_start.strftime("%Y%m%d%H")
    cap = ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR
    limiter = "redis"
    try:
        kind = await _refusal_trail_slot_redis(pair, hour, cap)
    except Exception:
        limiter = "in_process"
        workers = max(1, int(getattr(config, "GUNICORN_WORKERS", 1) or 1))
        cap = max(1, ENROLL_REFUSAL_TRAIL_CAP_PER_HOUR // workers)
        logger.warning(
            "Pilot enroll refusal trail: Redis unavailable; using the in-process share %s rows an hour", cap,
            exc_info=database.redis_client is not None,
        )
        kind = _refusal_trail_slot_in_process(pair, hour, cap)
    if kind is None:
        return None
    return {"kind": kind, "cap_per_hour": cap, "limiter": limiter, "hour_start": hour_start.isoformat()}


async def latest_refusals_by_hostname(*, tenant_id: str = "global") -> dict[str, dict[str, Any]]:
    """Map normalised hostname → latest refusal summary (reason + ts).

    Ignores rows past TTL (``expires_at`` / ``ts``) so idle expired refusals never
    drive roll-out as ``refused``; prune-on-write remains the store bound.
    """
    coll = _refusals_coll()
    if coll is None:
        return {}
    out: dict[str, dict[str, Any]] = {}
    now = utc_now()
    ttl_cut = now - timedelta(days=ENROLL_REFUSAL_TTL_DAYS)
    # Live rows: expires_at still in the future, or legacy docs without expires_at
    # whose ts is still inside the TTL window.
    live_query: dict[str, Any] = {
        "tenant_id": tenant_id,
        "$or": [
            {"expires_at": {"$gte": now}},
            {
                "expires_at": {"$exists": False},
                "ts": {"$gte": ttl_cut},
            },
        ],
    }
    try:
        cursor = coll.find(live_query).sort("ts", -1)
        async for doc in cursor:
            host = str(doc.get("hostname") or "")
            if not host or host in out:
                continue
            # Defence in depth if a driver returns a stale cursor row.
            expires_at = utc_aware(doc.get("expires_at"))
            if expires_at is not None and expires_at < now:
                continue
            ts = utc_aware(doc.get("ts"))
            if expires_at is None and ts is not None and ts < ttl_cut:
                continue
            out[host] = {
                "hostname": host,
                "reason": str(doc.get("reason") or ""),
                "ts": doc.get("ts"),
                "source_ip": doc.get("source_ip"),
                "code_id": doc.get("code_id"),
                "count": doc.get("count"),
            }
    except Exception:
        logger.warning("latest enroll refusals read failed", exc_info=True)
        return {}
    return out


def _enrollment_code_state(doc: dict[str, Any], *, now: datetime | None = None) -> str:
    when = utc_aware(now) or utc_now()
    if doc.get("revoked"):
        return "revoked"
    expires_at = utc_aware(doc.get("expires_at"))
    if expires_at and expires_at < when:
        return "expired"
    uses = int(doc.get("uses") or 0)
    max_uses = int(doc.get("max_uses") or 1)
    if uses >= max_uses:
        return "used_up"
    return "active"


async def list_enrollment_codes(*, tenant_id: str = "global") -> list[dict[str, Any]]:
    """List enrolment codes for a tenant. Never includes plaintext or hash."""
    coll = _codes_coll()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    now = utc_now()
    rows: list[dict[str, Any]] = []
    cursor = coll.find({"tenant_id": tenant_id}).sort("created_at", -1)
    async for doc in cursor:
        created_at = utc_aware(doc.get("created_at"))
        expires_at = utc_aware(doc.get("expires_at"))
        rows.append(
            {
                "code_id": str(doc.get("code_id") or ""),
                "created_by": str(doc.get("created_by") or ""),
                "created_at": created_at.isoformat() if created_at else None,
                "uses": int(doc.get("uses") or 0),
                "max_uses": int(doc.get("max_uses") or 1),
                "expires_at": expires_at.isoformat() if expires_at else None,
                "revoked": bool(doc.get("revoked")),
                "state": _enrollment_code_state(doc, now=now),
            }
        )
    return rows
