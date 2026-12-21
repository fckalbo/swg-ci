"""Redis-backed active license token persistence, with on-disk durability (F-036)."""

from __future__ import annotations

import json
import logging
import os
import stat
import time
from pathlib import Path
from typing import Any

from .. import config, database
from ..redis_call import redis_call, redis_call_or_none
from .schema import LicenseContext, LicensePayload, LicenseStatus
from .floor import apply_free_tier_floor
from .verify import verify_license_token

logger = logging.getLogger(__name__)

_ACTIVE_TOKEN_KEY = "swg:license:active:token"
_ACTIVE_PAYLOAD_KEY = "swg:license:active:payload"
_CACHE_EPOCH_KEY = "swg:license:cache_epoch"
_CACHE_TTL_SECONDS = 30
# Durable licence file must stay under the sidecar data volume (default /data).
_LICENSE_DATA_ROOT = Path("/data")

_cache: LicenseContext | None = None
_cache_at: float = 0.0
_cache_epoch: int = -1


def peek_license_context() -> LicenseContext | None:
    """Return the in-process licence cache without loading Redis (sync RBI cap helper), floored like
    ``resolve_license_context`` (OPS-05 r4)."""
    return apply_free_tier_floor(_cache) if _cache is not None else None


def _invalidate_cache() -> None:
    global _cache, _cache_at, _cache_epoch
    _cache = None
    _cache_at = 0.0
    _cache_epoch = -1


def _data_root() -> Path:
    raw = (getattr(config, "SWG_DATA_ROOT", None) or "").strip()
    if raw:
        return Path(raw).resolve()
    return Path(_LICENSE_DATA_ROOT).resolve()


def _active_path() -> Path:
    """Resolve ``SWG_LICENSE_ACTIVE_PATH`` and require it under the data root."""
    raw = (getattr(config, "SWG_LICENSE_ACTIVE_PATH", None) or "/data/license/active.token").strip()
    path = Path(raw or "/data/license/active.token")
    try:
        resolved = path.resolve(strict=False)
    except OSError as exc:
        raise ValueError(f"Invalid SWG_LICENSE_ACTIVE_PATH {path}: {exc}") from exc
    root = _data_root()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(
            f"SWG_LICENSE_ACTIVE_PATH {resolved} must stay under data root {root}"
        ) from exc
    return resolved


def _write_token_file(token: str) -> None:
    """Persist the active token under the data volume (mode 0600).

    On appliances ``/data`` is mounted; when the path is not writable (unit tests without
    the volume), log and continue — Redis still holds the cache until the file works.
    """
    path = _active_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(token.strip() + "\n", encoding="utf-8")
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        tmp.replace(path)
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        logger.warning("Could not persist licence file %s (Redis cache still written)", path, exc_info=True)


def _read_token_file() -> str | None:
    path = _active_path()
    try:
        if not path.is_file():
            return None
        raw = path.read_text(encoding="utf-8").strip()
        return raw or None
    except OSError:
        logger.warning("Could not read licence file %s", path, exc_info=True)
        return None


def _clear_token_file() -> None:
    path = _active_path()
    try:
        if path.is_file():
            path.unlink()
    except OSError:
        logger.warning("Could not remove licence file %s", path, exc_info=True)


async def _bump_cache_epoch() -> None:
    if database.redis_client is None:
        return
    await redis_call(database.redis_client.incr, _CACHE_EPOCH_KEY)


async def _current_cache_epoch() -> int:
    if database.redis_client is None:
        return 0
    raw = await redis_call_or_none(database.redis_client.get, _CACHE_EPOCH_KEY)
    try:
        return int(raw or 0)
    except (TypeError, ValueError):
        return 0


async def save_active_license(token: str, payload: LicensePayload) -> None:
    """Persist verified token + payload JSON to Redis and the durable licence file.

    W6F LABA-12 round 3: the licence clock is started (or advanced) on every copy first: a licence
    with no licence clock anywhere cannot be verified.
    """
    from .clock_guard import advance_licence_clock

    await advance_licence_clock()
    cleaned = token.strip()
    _write_token_file(cleaned)
    if database.redis_client is None:
        _invalidate_cache()
        raise RuntimeError("Redis unavailable")
    await redis_call(database.redis_client.set, _ACTIVE_TOKEN_KEY, cleaned)
    await redis_call(
        database.redis_client.set,
        _ACTIVE_PAYLOAD_KEY,
        payload.model_dump_json(),
    )
    _invalidate_cache()
    await _bump_cache_epoch()


async def clear_active_license() -> None:
    _clear_token_file()
    if database.redis_client is None:
        _invalidate_cache()
        return
    await redis_call(database.redis_client.delete, _ACTIVE_TOKEN_KEY, _ACTIVE_PAYLOAD_KEY)
    _invalidate_cache()
    await _bump_cache_epoch()


async def _load_token_from_redis() -> str | None:
    if database.redis_client is None:
        return None
    raw = await redis_call_or_none(database.redis_client.get, _ACTIVE_TOKEN_KEY)
    if raw is None:
        return None
    return str(raw).strip() or None


async def _hydrate_redis_from_file(token: str) -> None:
    """Refill Redis cache from the durable file after a flush or cold start."""
    if database.redis_client is None:
        return
    try:
        await redis_call(database.redis_client.set, _ACTIVE_TOKEN_KEY, token.strip())
        await _bump_cache_epoch()
    except Exception:
        logger.warning("Could not refill Redis licence cache from file", exc_info=True)


async def resolve_license_context(*, force_refresh: bool = False) -> LicenseContext:
    """Load and verify the active deployment license (cached briefly in-process)."""
    global _cache, _cache_at, _cache_epoch
    now = time.time()
    epoch = await _current_cache_epoch()
    cache_fresh = (
        not force_refresh
        and _cache is not None
        and _cache_epoch == epoch
        and (now - _cache_at) < _CACHE_TTL_SECONDS
    )
    if cache_fresh:
        return apply_free_tier_floor(_cache)

    token = await _load_token_from_redis()
    if not token:
        token = _read_token_file()
        if token:
            await _hydrate_redis_from_file(token)
    if not token:
        ctx = LicenseContext(status=LicenseStatus.MISSING, message="No active license in Redis")
        _cache = ctx
        _cache_at = now
        _cache_epoch = epoch
        return ctx

    # W6F LABA-12: dates are judged on the licence clock, which never runs backwards. A clock set
    # back gains nothing; a clock corrected by time sync no longer makes the licence "invalid".
    from .clock_guard import UNVERIFIED_MESSAGE, advance_licence_clock

    clock = await advance_licence_clock(int(now))
    # Round 3: with no readable copy of the licence clock (``clock.verified`` False) ``licence_now`` is
    # only the wall clock: the signature and the binding are still checked, the dates are not trusted.
    payload, status, message = verify_license_token(token, now=clock.licence_now)
    if status in (LicenseStatus.ACTIVE, LicenseStatus.GRACE):
        # Binding + sealed-image rules on every resolve, not only at activation: a token already in
        # Redis (from before an upgrade, or written there directly) must not outlive the rules.
        from .identity import binding_problem

        problem = await binding_problem(payload.deployment_id, pack_type=payload.pack_type)
        if problem:
            status, message = LicenseStatus.INVALID, problem
    if not clock.verified and status != LicenseStatus.INVALID:
        # Fail closed: a bad or wrong-box token stays INVALID; any other licence cannot be verified.
        status, message = LicenseStatus.UNVERIFIED, UNVERIFIED_MESSAGE
    if clock.rolled_back and status in (LicenseStatus.GRACE, LicenseStatus.EXPIRED):
        message = f"{message} {clock.describe()}".strip()
    if status != LicenseStatus.INVALID:
        _copy_token_to_folder(token)
    ctx = LicenseContext(
        status=status,
        payload=payload if status != LicenseStatus.INVALID else payload,
        verified_at=int(now),
        message=message,
        licence_clock=clock.licence_now,
        clock_behind_seconds=clock.behind_seconds if clock.rolled_back else 0,
    )
    _cache = ctx
    _cache_at = now
    _cache_epoch = epoch
    return apply_free_tier_floor(ctx)


async def get_active_lic_id() -> str | None:
    ctx = await resolve_license_context()
    if not ctx.is_valid or ctx.payload is None:
        return None
    return ctx.payload.lic_id


async def register_msp_tenant(lic_id: str, tenant_id: str) -> None:
    """Track tenant ids provisioned under an MSP license."""
    if database.redis_client is None:
        return
    key = f"swg:license:{lic_id}:meta:tenants"
    await redis_call(database.redis_client.sadd, key, tenant_id.strip())


async def list_msp_tenants(lic_id: str) -> set[str]:
    if database.redis_client is None:
        return set()
    key = f"swg:license:{lic_id}:meta:tenants"
    raw = await redis_call_or_none(database.redis_client.smembers, key)
    return {str(x) for x in (raw or set())}


def context_from_payload_dict(data: dict[str, Any], *, status: LicenseStatus) -> LicenseContext:
    """Build a LicenseContext from decoded claims (tests / admin API)."""
    payload = LicensePayload.model_validate(data)
    return LicenseContext(status=status, payload=payload, verified_at=int(time.time()))


_token_file_tried: str | None = None  # the token this process last tried to copy to the licence folder


def _copy_token_to_folder(token: str) -> None:
    """W6F LABA-12 round 5: a licence that is only in Redis (a box licensed before the licence folder
    became a volume) is written to the licence folder once, with the same write as activation, so a
    Redis flush no longer loses it (F-036). A file already there is left as it is."""
    global _token_file_tried
    if _token_file_tried == token or _read_token_file():
        return
    _token_file_tried = token
    _write_token_file(token)
