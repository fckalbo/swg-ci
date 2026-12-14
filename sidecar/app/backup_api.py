"""Policy backup / restore (superadmin)."""

from __future__ import annotations

import json
import logging
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import ResponseError
from redis.exceptions import TimeoutError as RedisTimeoutError

from . import blocklist_local, config, database, whitelist_local
from .admin_audit_chain import guarded_admin_change, record_admin_change
from .async_runtime import read_gzip_json_backup, run_blocking, write_gzip_json_backup
from .ai_pack import policy_store
from .ai_pack.policy_model import StoredPolicy
from .auth import Identity, get_tenant_key
from .policy_set_scan import scan_set_members_sorted
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["backup"])

# Inbox key when EXEC returns a command error after some MULTI ops may have applied (F-187).
_RESTORE_SWAP_INCOMPLETE_INBOX = "backup.restore_swap_incomplete"


async def _async_return(value: Any) -> Any:
    return value


def _safe_backup_basename(name: str) -> str:
    """Validate backup filename against path traversal and expected pattern."""
    if not name or "/" in name or "\\" in name or ".." in name:
        raise HTTPException(status_code=400, detail="Invalid filename")
    if not re.match(r"^swg-backup-[a-zA-Z0-9._-]+\.json\.gz$", name):
        raise HTTPException(status_code=400, detail="Invalid backup filename pattern")
    return name


def _config_public_snapshot() -> dict[str, Any]:
    """Non-secret operational flags for forensics."""
    keys = [
        "DEV_MODE",
        "LEARNER_AUTO_MODE",
        "LEARNER_DRY_RUN",
        "OFFLINE_HEAVY_ENABLED",
        "THREAT_FEED_ENABLED",
        "PII_REDACTION_ENABLED",
        "ADMIN_ALLOW_BASIC_AUTH",
        "JWT_ALGORITHM",
        "LOGIN_ACCESS_TOKEN_TTL_SECONDS",
    ]
    out: dict[str, Any] = {}
    for k in keys:
        out[k] = getattr(config, k, None)
    return out


async def _collect_redis_policies(tenant_id: str) -> dict[str, Any]:
    """Snapshot tenant whitelist, blocklist, overrides, and wildcard Redis keys."""
    r = database.redis_client
    wl_key = get_tenant_key("swg:whitelist", tenant_id=tenant_id)
    bl_key = get_tenant_key("swg:blocklist", tenant_id=tenant_id)
    ov_key = get_tenant_key("swg:overrides", tenant_id=tenant_id)
    aw_key = get_tenant_key("swg:active_wildcards", tenant_id=tenant_id)
    ab_key = get_tenant_key("swg:active_wildcard_bases", tenant_id=tenant_id)
    wm_key = get_tenant_key("swg:wildcard_meta", tenant_id=tenant_id)

    whitelist = await scan_set_members_sorted(wl_key)
    blocklist = await scan_set_members_sorted(bl_key)
    overrides = await r.hgetall(ov_key)
    active_wildcards = await scan_set_members_sorted(aw_key)
    active_bases = await scan_set_members_sorted(ab_key)
    wildcard_meta = await r.hgetall(wm_key)

    return {
        "tenant_id": tenant_id,
        "whitelist": whitelist,
        "blocklist": blocklist,
        "overrides": overrides,
        "active_wildcards": active_wildcards,
        "active_wildcard_bases": active_bases,
        "wildcard_meta": wildcard_meta,
    }


def _assert_restore_tenant_allowed(*, blob_tenant_id: str, principal: Identity) -> str:
    """Ensure backup tenant cannot overwrite another tenant's policy keys."""
    tid = (blob_tenant_id or "global").strip() or "global"
    caller = (principal.tenant_id or "global").strip() or "global"
    roles = set(principal.roles or [])
    if "superadmin" in roles:
        return tid
    if tid != caller:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Backup tenant_id '{tid}' does not match your tenant '{caller}'",
        )
    return tid


# The six tenant policy keys of a backup: (blob field, Redis key suffix, Redis type).
_POLICY_KEYS: tuple[tuple[str, str, str], ...] = (
    ("whitelist", "swg:whitelist", "set"),
    ("blocklist", "swg:blocklist", "set"),
    ("overrides", "swg:overrides", "hash"),
    ("active_wildcards", "swg:active_wildcards", "set"),
    ("active_wildcard_bases", "swg:active_wildcard_bases", "set"),
    ("wildcard_meta", "swg:wildcard_meta", "hash"),
)
_RESTORE_STAGING_TTL_SECONDS = 900  # a crashed restore leaves no staging key behind for long
_RESTORE_CHUNK = 5000


class RestoreRefused(Exception):
    """The backup cannot be restored as it is (bad values, counts differ). Nothing was changed."""


class RestoreOutcomeUnknown(Exception):
    """The connection was lost during the final swap: every list was replaced, or none was."""


class RestoreSwapIncomplete(Exception):
    """EXEC returned a command error; Redis may already have applied earlier queued commands."""

    def __init__(self, message: str, *, changed_keys: list[str], errors: list[str]) -> None:
        super().__init__(message)
        self.changed_keys = list(changed_keys)
        self.errors = list(errors)


def _policy_counts(values: dict[str, Any]) -> dict[str, int]:
    return {field: len(values[field]) for field, _suffix, _kind in _POLICY_KEYS}


def _redis_type_name(raw: Any) -> str:
    """Normalise redis-py TYPE output (str or bytes) to a lowercase name."""
    if raw is None:
        return "none"
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).decode("utf-8", errors="replace").lower()
    return str(raw).lower()


async def _assert_key_type_for_command(r: Any, key: str, *, want: str, what: str) -> None:
    """Abort before EXEC when ``key`` is not the Redis type ``want`` (or ``none`` if allowed)."""
    got = _redis_type_name(await r.type(key))
    if got != want:
        raise RestoreRefused(f"{what} has Redis type '{got}', need '{want}'")


async def _assert_generation_incrable(r: Any, gen_key: str) -> None:
    """INCR needs a missing key or a string integer; refuse other shapes before EXEC."""
    got = _redis_type_name(await r.type(gen_key))
    if got == "none":
        return
    if got != "string":
        raise RestoreRefused(f"policy_generation has Redis type '{got}', need 'string' for INCR")
    raw = await r.get(gen_key)
    try:
        int(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise RestoreRefused("policy_generation is not an integer; INCR would fail after the swap") from exc


async def _inbox_restore_swap_critical(*, changed_keys: list[str], errors: list[str]) -> None:
    """Surface a partial restore swap on the Health inbox (never claim the lists were untouched)."""
    try:
        from .notifications import inbox as notifications_inbox

        summary = (
            "A policy restore did not finish cleanly: some Redis commands in the final swap failed "
            f"after others may have applied. Changed keys: {', '.join(changed_keys) or '(none)'}. "
            f"Errors: {'; '.join(errors)}. Reload the allow/block lists, then retry the restore; "
            "staging keys under :restore: were kept when still present."
        )
        await notifications_inbox.upsert_firing(
            _RESTORE_SWAP_INCOMPLETE_INBOX,
            source="sidecar",
            name=_RESTORE_SWAP_INCOMPLETE_INBOX,
            severity="critical",
            summary=summary,
        )
    except Exception as exc:  # noqa: BLE001 — honesty of the HTTP reply must not depend on inbox
        logger.warning("restore swap-incomplete inbox notify failed: %s", type(exc).__name__)


def _validated_policy_values(blob: dict[str, Any]) -> dict[str, Any]:
    """The six lists of a backup as sets / string maps. Raises ``RestoreRefused`` on any other shape."""
    out: dict[str, Any] = {}
    for field, _suffix, kind in _POLICY_KEYS:
        raw = blob.get(field)
        if kind == "set":
            if raw is None:
                raw = []
            if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
                raise RestoreRefused(f"'{field}' in the backup is not a list of names")
            out[field] = set(raw)
        else:
            if raw is None:
                raw = {}
            if not isinstance(raw, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in raw.items()):
                raise RestoreRefused(f"'{field}' in the backup is not a map of names to values")
            out[field] = dict(raw)
    return out


def _check_counts(counts: dict[str, int], expected: dict[str, Any], *, what: str) -> None:
    for field, _suffix, _kind in _POLICY_KEYS:
        want = expected.get(field)
        if isinstance(want, bool) or not isinstance(want, int):
            raise RestoreRefused(f"{what} has no count for '{field}'")
        if counts[field] != want:
            raise RestoreRefused(f"'{field}' has {counts[field]} entries, {what} says {want}")


async def _restore_redis_policies(
    blob: dict[str, Any],
    *,
    principal: Identity,
    expected_counts: dict[str, Any] | None = None,
) -> tuple[str, dict[str, int]]:
    """Replace tenant policy Redis keys from a backup ``redis_policies`` blob, all or nothing.

    The new key set is built under temporary keys, counted against the backup (and its manifest
    when it has one), then swapped in with one MULTI (RENAME per key) that also bumps
    ``swg:policy_generation``. Values the transaction touches are type-checked under WATCH before
    EXEC. If EXEC still returns a command error, raises ``RestoreSwapIncomplete`` (lists may have
    changed; staging kept) instead of claiming nothing changed.
    Returns ``(tenant_id, counts)``.
    """
    tenant_id = _assert_restore_tenant_allowed(
        blob_tenant_id=str(blob.get("tenant_id") or "global"),
        principal=principal,
    )
    values = _validated_policy_values(blob)
    counts = _policy_counts(values)
    if expected_counts is not None:
        _check_counts(counts, expected_counts, what="the backup manifest")

    r = database.redis_client
    token = secrets.token_hex(8)
    live = {field: get_tenant_key(suffix, tenant_id=tenant_id) for field, suffix, _kind in _POLICY_KEYS}
    staged = {field: f"{key}:restore:{token}" for field, key in live.items()}
    gen_key = get_tenant_key("swg:policy_generation", tenant_id=tenant_id)
    filled = [field for field, _suffix, _kind in _POLICY_KEYS if values[field]]

    try:
        for field, _suffix, kind in _POLICY_KEYS:
            if field not in filled:
                continue
            key = staged[field]
            if kind == "set":
                members = sorted(values[field])
                for i in range(0, len(members), _RESTORE_CHUNK):
                    await r.sadd(key, *members[i : i + _RESTORE_CHUNK])
                    if i == 0:
                        await r.expire(key, _RESTORE_STAGING_TTL_SECONDS)
            else:
                items = list(values[field].items())
                for i in range(0, len(items), _RESTORE_CHUNK):
                    await r.hset(key, mapping=dict(items[i : i + _RESTORE_CHUNK]))
                    if i == 0:
                        await r.expire(key, _RESTORE_STAGING_TTL_SECONDS)

        async with r.pipeline(transaction=True) as pipe:
            # WATCH generation + live targets + staging: any change after this aborts EXEC.
            # Type-check every value the transaction touches before MULTI so a bad INCR target
            # cannot leave RENAMES applied while the API claims nothing changed (F-187).
            watch_keys = [gen_key, *[live[f] for f, _s, _k in _POLICY_KEYS]]
            if filled:
                watch_keys.extend(staged[f] for f in filled)
            await pipe.watch(*watch_keys)
            built = {
                field: (
                    (await r.scard(staged[field]) if kind == "set" else await r.hlen(staged[field]))
                    if field in filled
                    else 0
                )
                for field, _suffix, kind in _POLICY_KEYS
            }
            _check_counts(built, counts, what="the backup")
            for field, _suffix, kind in _POLICY_KEYS:
                if field not in filled:
                    continue
                await _assert_key_type_for_command(
                    r, staged[field], want=kind, what=f"staged '{field}'"
                )
            await _assert_generation_incrable(r, gen_key)
            pipe.multi()
            # Track which result index belongs to a mutating command (rename/delete/incr).
            mutators: list[tuple[str, str]] = []  # (op, key)
            for field, _suffix, _kind in _POLICY_KEYS:
                if field in filled:
                    pipe.rename(staged[field], live[field])
                    mutators.append(("rename", live[field]))
                    pipe.persist(live[field])  # RENAME keeps the staging TTL
                    mutators.append(("persist", live[field]))
                else:
                    pipe.delete(live[field])  # empty in the backup: empty after the restore
                    mutators.append(("delete", live[field]))
            # Same transaction: no verdict cached before the restore is served after it.
            pipe.incr(gen_key)
            mutators.append(("incr", gen_key))
            try:
                results = await pipe.execute(raise_on_error=False)
            except (RedisConnectionError, RedisTimeoutError) as exc:
                raise RestoreOutcomeUnknown(str(exc)) from exc
            # WatchError from execute() propagates: nothing applied; outer cleanup removes staging.
            if not isinstance(results, list):
                raise RestoreOutcomeUnknown(f"unexpected EXEC result type: {type(results).__name__}")
            if len(results) != len(mutators):
                raise RestoreSwapIncomplete(
                    f"restore MULTI/EXEC returned {len(results)} results for {len(mutators)} commands",
                    changed_keys=[],
                    errors=[f"result length mismatch: got {len(results)}, want {len(mutators)}"],
                )
            errors: list[str] = []
            changed_keys: list[str] = []
            for (op, key), res in zip(mutators, results, strict=True):
                if isinstance(res, ResponseError):
                    errors.append(f"{op} {key}: {res}")
                    continue
                if op in ("rename", "delete", "incr"):
                    changed_keys.append(key)
            if errors:
                raise RestoreSwapIncomplete(
                    "restore MULTI/EXEC returned command errors",
                    changed_keys=changed_keys,
                    errors=errors,
                )
    except RestoreSwapIncomplete:
        # Keep :restore: staging keys for retry / forensics when still present after a partial EXEC.
        raise
    except BaseException:
        try:
            await r.delete(*staged.values())
        except Exception as cleanup_exc:  # noqa: BLE001 - the staging TTL removes them
            logger.warning("restore: staging keys not removed now (%s); they expire", type(cleanup_exc).__name__)
        raise
    return tenant_id, counts


@router.post("/backup/create")
async def create_backup(
    request: Request = None,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Write a gzip JSON backup of Redis policies, config flags, and recent audit rows."""
    tenant_id = "global"
    started = {"tenant_id": tenant_id}

    async def perform() -> dict[str, Any]:
        backup_root = Path(config.BACKUP_DIRECTORY)
        await run_blocking(backup_root.mkdir, parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_user = re.sub(r"[^\w.-]+", "_", principal.user_id)[:64] or "user"
        filename = f"swg-backup-{ts}-{safe_user}.json.gz"
        path = backup_root / filename
        redis_policies = await _collect_redis_policies(tenant_id)
        counts = _policy_counts(redis_policies)
        audit_export: list[dict[str, Any]] = []
        cursor = database.admin_audit_collection.find({}).sort("timestamp", -1).limit(2000)
        async for doc in cursor:
            doc.pop("_id", None)
            if isinstance(doc.get("timestamp"), datetime):
                doc["timestamp"] = doc["timestamp"].isoformat()
            audit_export.append(doc)
        payload = {
            "version": 1,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "created_by": principal.user_id,
            "redis_policies": redis_policies,
            "manifest": {"redis_policies": counts},
            "config_snapshot": _config_public_snapshot(),
            "admin_audit_export": audit_export,
        }
        try:
            payload["ai_guard_policy"] = policy_store.export_for_backup(await policy_store.load_stored())
        except Exception as exc:  # noqa: BLE001
            logger.warning("backup: AI policy not included (%s)", type(exc).__name__)
        size_bytes = await run_blocking(write_gzip_json_backup, path, payload)
        meta = {
            "filename": filename,
            "size_bytes": size_bytes,
            "created_at": datetime.now(timezone.utc),
            "created_by": principal.user_id,
        }
        await database.backups_meta_collection.insert_one(meta)
        return {"filename": filename, "size_bytes": size_bytes, "counts": counts}

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant_id,
        action="backup_create",
        started_details=started,
        perform=perform,
        completed_details=lambda r: r,
    )
    return {
        "task_id": out["filename"],
        "filename": out["filename"],
        "size_bytes": out["size_bytes"],
        "status": "completed",
        "counts": out["counts"],
    }


@router.get("/backups")
async def list_backups(principal: Identity = Depends(require_role("superadmin"))):
    """List backup metadata records from MongoDB (newest first)."""
    cursor = database.backups_meta_collection.find({}).sort("created_at", -1).limit(100)
    items: list[dict[str, Any]] = []
    async for doc in cursor:
        doc.pop("_id", None)
        if isinstance(doc.get("created_at"), datetime):
            doc["created_at"] = doc["created_at"].isoformat()
        items.append(doc)
    return {"backups": items}


@router.get("/backup/download/{filename}")
async def download_backup(
    filename: str,
    request: Request = None,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Stream a backup tarball from the host backup directory."""
    name = _safe_backup_basename(filename.strip())
    path = Path(config.BACKUP_DIRECTORY) / name
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Backup file not found on this host")
    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="backup_download",
        started_details={"filename": name},
        perform=lambda: _async_return(name),
        completed_details=lambda _n: {"filename": name},
    )
    return FileResponse(
        path=str(path),
        media_type="application/gzip",
        filename=name,
    )


class RestoreBody(BaseModel):
    """Restore request naming a backup file on disk."""

    filename: str = Field(..., min_length=8, max_length=256)
    confirm: bool = False


@router.post("/backup/restore")
async def restore_backup(
    body: RestoreBody,
    request: Request = None,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Destructively restore Redis policy keys from a on-disk gzip backup (all or nothing)."""
    if not body.confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Set confirm=true after acknowledging destructive restore of Redis policy keys",
        )
    name = _safe_backup_basename(body.filename.strip())
    path = Path(config.BACKUP_DIRECTORY) / name
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Backup file not found on this host")

    data = await run_blocking(read_gzip_json_backup, path)
    if int(data.get("version", 0)) != 1:
        raise HTTPException(status_code=400, detail="Unsupported backup version")

    rp = data.get("redis_policies")
    if not isinstance(rp, dict):
        raise HTTPException(status_code=400, detail="Invalid redis_policies in backup")

    ai_policy = data.get("ai_guard_policy")
    if ai_policy is not None:
        try:
            StoredPolicy.model_validate(ai_policy)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail="Invalid ai_guard_policy in backup") from exc

    # Backups from r1.0.x carry no rule counts: restorable, the manifest check is skipped with a warning.
    warnings: list[str] = []
    manifest = data.get("manifest")
    expected = manifest.get("redis_policies") if isinstance(manifest, dict) else None
    if not isinstance(expected, dict):
        expected = None
        warnings.append(
            "This backup has no rule counts (made before r1.1.0): the count check against the manifest was skipped."
        )

    started = {"filename": name, "manifest_check": "passed" if expected is not None else "skipped"}

    async def perform() -> dict[str, Any]:
        try:
            tid, counts = await _restore_redis_policies(rp, principal=principal, expected_counts=expected)
        except HTTPException:
            raise
        except RestoreRefused as exc:
            raise HTTPException(status_code=400, detail=f"Restore refused, nothing was changed: {exc}") from exc
        except RestoreOutcomeUnknown as exc:
            logger.error("restore: connection lost during the final swap (%s)", exc)
            raise HTTPException(
                status_code=503,
                detail=(
                    "Restore not confirmed: the connection to the policy store was lost during the final step. "
                    "Either every list was replaced or none was; reload the lists to check, then retry."
                ),
            ) from exc
        except RestoreSwapIncomplete as exc:
            logger.error(
                "restore: MULTI/EXEC incomplete changed=%s errors=%s",
                exc.changed_keys,
                exc.errors,
            )
            await _inbox_restore_swap_critical(changed_keys=exc.changed_keys, errors=exc.errors)
            changed = ", ".join(exc.changed_keys) if exc.changed_keys else "(none confirmed)"
            raise HTTPException(
                status_code=503,
                detail=(
                    "Restore did not finish cleanly; some policy keys may have changed: "
                    f"{changed}. Errors: {'; '.join(exc.errors)}. "
                    "Staging keys under :restore: were kept when still present; reload the lists, then retry."
                ),
            ) from exc
        except Exception as exc:  # noqa: BLE001
            logger.exception("restore failed before the swap; live policy keys unchanged")
            raise HTTPException(
                status_code=503,
                detail=f"Restore failed, nothing was changed: {type(exc).__name__}: {exc}",
            ) from exc
        details: dict[str, Any] = {
            "filename": name,
            "tenant_id": tid,
            "counts": counts,
            "manifest_check": started["manifest_check"],
            "ai_guard_policy": "not_in_backup",
        }
        ai_error: Exception | None = None
        if ai_policy is not None:
            try:
                await policy_store.restore_from_backup(ai_policy, user_id=principal.user_id)
                details["ai_guard_policy"] = "restored"
            except Exception as exc:  # noqa: BLE001
                logger.exception("restore: lists restored, AI policy not restored")
                details["ai_guard_policy"] = "failed"
                ai_error = exc
        if config.WHITELIST_LOCAL_ENABLED:
            await whitelist_local.refresh_tenant_from_redis(tid)
            await whitelist_local.publish_reload(tid)
        if config.BLOCKLIST_LOCAL_ENABLED:
            await blocklist_local.refresh_tenant_from_redis(tid)
            await blocklist_local.publish_reload(tid)
        if ai_error is not None:
            raise HTTPException(
                status_code=500,
                detail=(
                    "The allow and block lists were restored, but the AI policy in the backup was not: "
                    f"{type(ai_error).__name__}. Restore again or set the AI policy by hand."
                ),
            ) from ai_error
        return {"tenant_id": tid, "counts": counts, **details}

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id="global",
        action="backup_restore",
        started_details=started,
        perform=perform,
        completed_details=lambda r: {
            "tenant_id": r["tenant_id"],
            "counts": r["counts"],
            "filename": name,
            "manifest_check": r["manifest_check"],
            "ai_guard_policy": r.get("ai_guard_policy"),
        },
    )
    return {
        "status": "restored",
        "filename": name,
        "tenant_id": out["tenant_id"],
        "counts": out["counts"],
        "manifest_check": out["manifest_check"],
        "warnings": warnings,
    }
