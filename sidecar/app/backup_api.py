"""Configuration backup / restore (superadmin).

Bundle contents (not a full appliance image):
  - Redis policy keys (whitelist, blocklist, overrides, wildcard helpers) for the tenant
  - Public non-secret config flags (``config_snapshot``)
  - Recent admin audit rows (export, not a full Mongo dump)
  - AI Guard policy when loadable
  - ``integrity.sha256`` over the payload excluding the integrity object itself

Never in a bundle (``NEVER_IN_BACKUP``): ``endpoint_activity``, the endpoint activity store (W7 AS-10;
reports/w7-endpoint-activity-plan.md §3.10, E33). A backup would outlive its retention, so a restore
brings back no activity row; create refuses to write a file that would hold it, and the nightly
mongodump (scripts/appliance/run-automated-backup.sh) excludes it by name. ``endpoint_switches`` (the
switch document) is configuration and is not excluded.

Cryptographic integrity is SHA-256 today. An optional ``integrity.signature`` field is reserved
for W4-S signed release verification; absence is allowed. Offline *update* bundles are W4-U.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import ResponseError
from redis.exceptions import TimeoutError as RedisTimeoutError

from . import blocklist_local, config, database, whitelist_local
from .admin_audit_chain import guarded_admin_change
from .async_runtime import run_blocking, write_gzip_json_backup_sized
from .ai_pack import policy_store
from .ai_pack.policy_model import StoredPolicy
from .auth import Identity, get_tenant_key
from .policy_set_scan import scan_set_members_sorted
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["backup"])

# Caps via env (kept in this module — do not widen config.py ownership for W4-B).
BACKUP_UPLOAD_MAX_COMPRESSED_BYTES = int(
    (os.getenv("BACKUP_UPLOAD_MAX_COMPRESSED_BYTES") or str(32 * 1024 * 1024)).strip() or str(32 * 1024 * 1024)
)
BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES = int(
    (os.getenv("BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES") or str(128 * 1024 * 1024)).strip()
    or str(128 * 1024 * 1024)
)
# Entry cap = what this appliance fills by itself, plus room for what operators add by hand.
# The old fixed 500,000 sat below the product's own default feeds: a fresh Lite box holds the
# Tranco allow list (WHITELIST_TRANCO_MAX_DOMAINS, default 1,000,000; proof33 counted 1,000,003)
# plus the domain block feed (DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS, default 200,000; proof33 90,767),
# so every backup it made was refused by its own verify/restore (413).
# The default is a fixed 2,000,000. The default feeds + audit rows per backup + 500,000 headroom
# (1,702,000) fit under it; the proof33 box (1,092,770) uses 55%. Feed settings never raise it:
# a raised feed limit must not silently raise what an upload may make the sidecar parse and Redis
# store. Only an explicit BACKUP_UPLOAD_MAX_ENTRIES moves it. A box configured to hold more is
# warned at start and told at create time (413, no file).
# The byte caps (32 MiB compressed, 128 MiB inflated, checked before JSON parse) bound parse
# memory; the entry cap bounds the Redis write volume of a restore, and a restore checks that
# Redis has room before it stages anything (_assert_redis_room_for_staging).
BACKUP_AUDIT_EXPORT_LIMIT = 2000
BACKUP_ENTRY_HEADROOM = 500_000
BACKUP_ENTRY_DEFAULT = 2_000_000
# W7 AS-10 (design §3.10, E33): stores no backup, support bundle or SIEM export ever carries. The
# endpoint activity store exists from AS-2 on; it is excluded by name before it exists.
# scripts/appliance/run-automated-backup.sh passes each to mongodump as --excludeCollection.
NEVER_IN_BACKUP: frozenset[str] = frozenset({"endpoint_activity"})


def refuse_never_in_backup(payload: dict[str, Any]) -> None:
    """Raise ``ValueError`` naming the store when ``payload`` would carry one of ``NEVER_IN_BACKUP``
    (as a section, in the manifest, or in ``bundle_contents``)."""
    manifest = payload.get("manifest")
    contents = payload.get("bundle_contents")
    named = set(payload)
    if isinstance(manifest, dict):
        named |= set(manifest)
    if isinstance(contents, list):
        named |= {str(c) for c in contents}
    hit = sorted(named & NEVER_IN_BACKUP)
    if hit:
        raise ValueError(f"a backup never holds {', '.join(hit)} (endpoint activity is not backed up)")


# Ops readiness r1.1.0 row 16: what a configuration backup never holds, named on every restore answer
# (success and partial). Stable ids, in this order; the console builds on them. Not a bundle change.
NOT_IN_BACKUP: tuple[str, ...] = (
    "identity_rules",  # Mongo identity_rules + identity_rule_exceptions (database.py:484, 489)
    "siem_destination",  # Redis swg:integrations:log_export, secrets sealed with this box's key (integrations/log_export.py:29)
    "pagerduty_key",  # its own volume, /var/lib/swg/alertmanager-pagerduty (mail/pagerduty.py:33)
    "metrics_push_destinations",  # Mongo metrics_push (metrics_push.py:63); token and CA in /var/lib/amastan/metrics-push
    "chat_channels",  # Mongo mail_settings, _id chat_channels (mail_engine/chat.py:45, :112)
)
# Always the LAST warning: the console toast shows warnings[0], which stays a real restore problem.
NOT_IN_BACKUP_WARNING = (
    "Configuration backups do not hold person and group web rules, or the SIEM destination, PagerDuty key, "
    "metrics push destinations and chat channels. This restore left them as they are on this appliance."
)


def backup_entries_needed() -> int:
    """Entries a backup of this box can reach at its configured feed limits, plus headroom."""
    feeds = int(config.WHITELIST_TRANCO_MAX_DOMAINS) + int(config.DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS)
    return feeds + BACKUP_AUDIT_EXPORT_LIMIT + BACKUP_ENTRY_HEADROOM


def default_backup_max_entries() -> int:
    """The entry cap when BACKUP_UPLOAD_MAX_ENTRIES is unset. Fixed: feed settings never raise it."""
    return BACKUP_ENTRY_DEFAULT


BACKUP_UPLOAD_MAX_ENTRIES = int(
    (os.getenv("BACKUP_UPLOAD_MAX_ENTRIES") or "").strip() or str(default_backup_max_entries())
)


def warn_if_feeds_exceed_entry_cap() -> bool:
    """Log once at start when the feed limits let this box outgrow its own backup cap."""
    need = backup_entries_needed()
    if need <= BACKUP_UPLOAD_MAX_ENTRIES:
        return False
    logger.warning(
        "backup: feed limits allow %d entries (with headroom), above the backup entry cap %d; "
        "backups of a full box will be refused. Set BACKUP_UPLOAD_MAX_ENTRIES on purpose or lower "
        "WHITELIST_TRANCO_MAX_DOMAINS / DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS.",
        need,
        BACKUP_UPLOAD_MAX_ENTRIES,
    )
    return True


warn_if_feeds_exceed_entry_cap()

# Inbox key when EXEC returns a command error after some MULTI ops may have applied (F-187).
_RESTORE_SWAP_INCOMPLETE_INBOX = "backup.restore_swap_incomplete"


def _safe_backup_basename(name: str) -> str:
    """Validate backup filename against path traversal and expected pattern."""
    if not name or "/" in name or "\\" in name or ".." in name:
        raise HTTPException(status_code=400, detail="Invalid filename")
    if not re.match(r"^swg-backup-[a-zA-Z0-9._-]+\.json\.gz$", name):
        raise HTTPException(status_code=400, detail="Invalid backup filename pattern")
    return name


def _resolve_backup_on_disk(name: str) -> Path:
    """Resolve ``name`` to a regular file under ``BACKUP_DIRECTORY``.

    Refuses symlinks and any path that resolves outside the real backup directory.
    Plain 4xx on refuse (no follow / no read-through).
    """
    root = Path(config.BACKUP_DIRECTORY).resolve()
    candidate = root / name
    if candidate.is_symlink():
        raise HTTPException(status_code=400, detail="Backup path is a symlink")
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Backup file not found on this host") from exc
    except OSError as exc:
        raise HTTPException(status_code=400, detail="Backup path is not readable") from exc
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Backup path escapes backup directory") from exc
    if resolved.is_symlink() or not resolved.is_file():
        raise HTTPException(status_code=400, detail="Backup path is not a regular file")
    return resolved


def _read_backup_compressed(path: Path) -> bytes:
    """Read compressed backup bytes from ``path`` (patch point for TOCTOU tests)."""
    return path.read_bytes()


def _load_backup_file_capped(path: Path) -> dict[str, Any]:
    """Read ``path`` once with decompress/entry caps and return the parsed object."""
    compressed = _read_backup_compressed(path)
    if len(compressed) > BACKUP_UPLOAD_MAX_COMPRESSED_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Backup file exceeds compressed size cap",
        )
    try:
        raw = decompress_gzip_limited(
            compressed, max_decompressed=BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    data = _parse_backup_json(raw)
    if count_backup_entries(data) > BACKUP_UPLOAD_MAX_ENTRIES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Backup exceeds entry-count cap",
        )
    return data


def _load_backup_for_restore(path: Path) -> tuple[dict[str, Any], list[str]]:
    """Read once (capped), verify those bytes, return ``(payload, warnings)``.

    Restore must use this payload only — never re-open the path after verify (TOCTOU).
    Pre-integrity backups missing ``integrity.sha256`` may proceed with a warning after schema checks.
    """
    warnings: list[str] = []
    data = _load_backup_file_capped(path)
    try:
        verify_backup_payload(data)
    except HTTPException as exc:
        detail = str(exc.detail).lower()
        if exc.status_code == 400 and "missing integrity" in detail:
            if int(data.get("version", 0) or 0) != 1:
                raise HTTPException(status_code=400, detail="Unsupported backup version") from exc
            rp_probe = data.get("redis_policies")
            if not isinstance(rp_probe, dict):
                raise HTTPException(status_code=400, detail="Invalid redis_policies in backup") from exc
            try:
                _validated_policy_values(rp_probe)
            except RestoreRefused as refused:
                raise HTTPException(
                    status_code=400, detail=f"Invalid redis_policies: {refused}"
                ) from refused
            warnings.append(
                "This backup has no integrity.sha256 (made before r1.1.0 integrity): hash verify was skipped."
            )
        else:
            raise
    return data, warnings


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


def compute_backup_integrity_sha256(payload: dict[str, Any]) -> str:
    """SHA-256 of canonical JSON for ``payload`` excluding the ``integrity`` object."""
    body = {k: v for k, v in payload.items() if k != "integrity"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def decompress_gzip_limited(compressed: bytes, *, max_decompressed: int) -> bytes:
    """Inflate gzip bytes, refusing once decompressed size would exceed ``max_decompressed``.

    Runs before JSON parsing so a gzip bomb cannot force a full inflate+parse.
    """
    if max_decompressed <= 0:
        raise ValueError("max_decompressed must be positive")
    if not compressed:
        raise ValueError("empty gzip payload")
    dec = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    out = bytearray()
    remaining = compressed
    while remaining:
        room = max_decompressed - len(out)
        if room <= 0:
            raise ValueError("decompressed backup exceeds size cap")
        chunk = dec.decompress(remaining, max_length=room)
        remaining = dec.unconsumed_tail
        out.extend(chunk)
        if len(out) > max_decompressed:
            raise ValueError("decompressed backup exceeds size cap")
        if dec.eof:
            break
        if not chunk and remaining:
            raise ValueError("decompressed backup exceeds size cap")
    try:
        tail = dec.flush()
    except zlib.error as exc:
        raise ValueError(f"invalid gzip: {exc}") from exc
    if len(out) + len(tail) > max_decompressed:
        raise ValueError("decompressed backup exceeds size cap")
    out.extend(tail)
    if not dec.eof and remaining:
        raise ValueError("decompressed backup exceeds size cap")
    return bytes(out)


def count_backup_entries(payload: dict[str, Any]) -> int:
    """Count policy / audit entries used as the upload entry-count cap."""
    total = 0
    rp = payload.get("redis_policies")
    if isinstance(rp, dict):
        for field, _suffix, kind in _POLICY_KEYS:
            raw = rp.get(field)
            if kind == "set":
                if isinstance(raw, list):
                    total += len(raw)
            elif isinstance(raw, dict):
                total += len(raw)
    audit = payload.get("admin_audit_export")
    if isinstance(audit, list):
        total += len(audit)
    files = payload.get("allowlisted_files")
    if isinstance(files, list):
        total += len(files)
    elif isinstance(files, dict):
        total += len(files)
    return total


def attach_backup_integrity(payload: dict[str, Any]) -> dict[str, Any]:
    """Mutate ``payload`` to include ``integrity.sha256`` (and leave signature unset for W4-S)."""
    digest = compute_backup_integrity_sha256(payload)
    payload["integrity"] = {
        "alg": "sha256",
        "sha256": digest,
        # Optional: W4-S may add "signature" for cosign/offline verify. Hash-only is shipped now.
    }
    return payload


def _parse_backup_json(raw: bytes) -> dict[str, Any]:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"Backup is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Backup JSON must be an object")
    return data


def verify_backup_payload(data: dict[str, Any]) -> dict[str, Any]:
    """Schema + integrity check. Raises HTTPException on failure; never mutates Redis."""
    if int(data.get("version", 0) or 0) != 1:
        raise HTTPException(status_code=400, detail="Unsupported backup version")
    rp = data.get("redis_policies")
    if not isinstance(rp, dict):
        raise HTTPException(status_code=400, detail="Invalid redis_policies in backup")
    try:
        _validated_policy_values(rp)
    except RestoreRefused as exc:
        raise HTTPException(status_code=400, detail=f"Invalid redis_policies: {exc}") from exc
    ai_policy = data.get("ai_guard_policy")
    if ai_policy is not None:
        try:
            StoredPolicy.model_validate(ai_policy)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail="Invalid ai_guard_policy in backup") from exc
    integrity = data.get("integrity")
    if not isinstance(integrity, dict):
        raise HTTPException(status_code=400, detail="Backup missing integrity.sha256")
    got = str(integrity.get("sha256") or "").strip().lower()
    if len(got) != 64 or any(c not in "0123456789abcdef" for c in got):
        raise HTTPException(status_code=400, detail="Backup integrity.sha256 is not a hex digest")
    expect = compute_backup_integrity_sha256(data)
    if got != expect:
        raise HTTPException(status_code=400, detail="Backup integrity check failed")
    # W4-S hook: if a signature is present, refuse unless a verifier is wired later.
    sig = integrity.get("signature")
    if sig not in (None, "", {}):
        # Hash still verified above. Signature verify is owned by W4-S; call out in API response.
        logger.info("backup verify: integrity.signature present; W4-S verifier not wired — hash-only OK")
    return {
        "ok": True,
        "version": 1,
        "integrity": {"alg": "sha256", "sha256": expect},
        "entry_count": count_backup_entries(data),
        "signature_checked": False,
    }


async def verify_backup_file(path: Path) -> dict[str, Any]:
    """Read ``path`` once with decompress caps, then ``verify_backup_payload``."""

    def _load() -> dict[str, Any]:
        data = _load_backup_file_capped(path)
        return verify_backup_payload(data)

    return await run_blocking(_load)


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
# A restore stages every list next to the live one, so Redis holds both until the swap. Measured
# on the pinned redis:8-alpine image (2026-12-16): a set member costs its length + 19..27 bytes, a
# hash field key + value + ~35 bytes. The estimate adds margin to both. The reserve covers the
# dict rehash while a set grows and the box's own writes during the restore. Without room, Redis
# (maxmemory-policy volatile-lru) would evict keys that carry a TTL: caches, sessions, counters.
_STAGE_SET_MEMBER_OVERHEAD = 48
_STAGE_HASH_FIELD_OVERHEAD = 80
_STAGE_RESERVE_MIN_BYTES = 16 * 1024 * 1024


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


class _PartialRestore(HTTPException):
    """The lists were restored, the AI policy was not (500). Carries the restore's warnings to the answer."""

    def __init__(self, *, detail: str, warnings: list[str]) -> None:
        super().__init__(status_code=500, detail=detail)
        self.warnings = list(warnings)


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


def _staging_bytes(values: dict[str, Any]) -> int:
    """Upper estimate of the Redis memory the staged copies of ``values`` take."""
    total = 0
    for field, _suffix, kind in _POLICY_KEYS:
        v = values[field]
        if kind == "set":
            total += sum(len(m.encode("utf-8")) + _STAGE_SET_MEMBER_OVERHEAD for m in v)
        else:
            total += sum(
                len(k.encode("utf-8")) + len(str(x).encode("utf-8")) + _STAGE_HASH_FIELD_OVERHEAD
                for k, x in v.items()
            )
    return total


async def _assert_redis_room_for_staging(r: Any, values: dict[str, Any]) -> None:
    """Refuse before staging anything when Redis cannot hold the staged copies next to the live lists.

    The limit is Redis ``maxmemory`` (every product layout sets it); with no maxmemory, the
    system memory Redis reports. A limit that cannot be read refuses the restore.
    """
    need = _staging_bytes(values)
    try:
        info = await r.info("memory")
        used = int(info["used_memory"])
        limit = int(info.get("maxmemory") or 0) or int(info.get("total_system_memory") or 0)
    except (RedisConnectionError, RedisTimeoutError, ResponseError, KeyError, TypeError, ValueError) as exc:
        raise RestoreRefused(f"Redis memory could not be read ({type(exc).__name__})") from exc
    if limit <= 0:
        raise RestoreRefused("Redis reports no memory limit; room for the restore cannot be checked")
    reserve = max(_STAGE_RESERVE_MIN_BYTES, limit // 20)
    free = limit - used - reserve
    if need > free:
        mib = 1024 * 1024
        raise RestoreRefused(
            f"Redis has no room to stage this backup next to the live lists: it needs about "
            f"{need // mib} MiB and {max(free, 0) // mib} MiB is free ({used // mib} of {limit // mib} MiB "
            f"used, {reserve // mib} MiB kept spare). Raise SWG_REDIS_MAXMEMORY and the Redis memory "
            "limit, or trim the lists, then retry."
        )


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
    if expected_counts is not None:
        _check_counts(_policy_counts(values), expected_counts, what="the backup manifest")
    # BE-01: the bases set is derived from the wildcards, never taken from the backup. A backup
    # made on a box with the add-only sync carries bases of removed wildcards; restoring them
    # would allow those sites again. Built in the same swap, so it matches the wildcards exactly.
    values["active_wildcard_bases"] = database.wildcard_bases_for(values["active_wildcards"])
    counts = _policy_counts(values)

    r = database.redis_client
    await _assert_redis_room_for_staging(r, values)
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
        cursor = (
            database.admin_audit_collection.find({})
            .sort("timestamp", -1)
            .limit(BACKUP_AUDIT_EXPORT_LIMIT)
        )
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
            "bundle_kind": "configuration",
            "bundle_contents": [
                "redis_policies",
                "config_snapshot",
                "admin_audit_export",
                "ai_guard_policy",
                "integrity.sha256",
            ],
        }
        try:
            payload["ai_guard_policy"] = policy_store.export_for_backup(await policy_store.load_stored())
        except Exception as exc:  # noqa: BLE001
            logger.warning("backup: AI policy not included (%s)", type(exc).__name__)
        # Never write a backup this appliance's own verify/restore would refuse: say so now instead.
        entries = count_backup_entries(payload)
        if entries > BACKUP_UPLOAD_MAX_ENTRIES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=(
                    f"Backup not written: this appliance holds {entries} entries, above the backup "
                    f"entry-count cap ({BACKUP_UPLOAD_MAX_ENTRIES}). Raise BACKUP_UPLOAD_MAX_ENTRIES "
                    "or trim the allow/block lists."
                ),
            )
        try:
            refuse_never_in_backup(payload)
        except ValueError as exc:
            logger.error("backup: not written: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Backup not written: {exc}."
            ) from exc
        attach_backup_integrity(payload)
        size_bytes, inflated_bytes = await run_blocking(write_gzip_json_backup_sized, path, payload)
        if size_bytes > BACKUP_UPLOAD_MAX_COMPRESSED_BYTES:
            await run_blocking(path.unlink, missing_ok=True)
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=(
                    f"Backup not kept: {size_bytes} compressed bytes, above the backup size cap "
                    f"({BACKUP_UPLOAD_MAX_COMPRESSED_BYTES}). Raise BACKUP_UPLOAD_MAX_COMPRESSED_BYTES."
                ),
            )
        if inflated_bytes > BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES:
            await run_blocking(path.unlink, missing_ok=True)
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=(
                    f"Backup not kept: {inflated_bytes} bytes once inflated, above the backup inflated size "
                    f"cap ({BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES}) that verify and restore enforce. "
                    "Raise BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES."
                ),
            )
        meta = {
            "filename": filename,
            "size_bytes": size_bytes,
            "created_at": datetime.now(timezone.utc),
            "created_by": principal.user_id,
            "counts": counts,
            "integrity_sha256": payload["integrity"]["sha256"],
            "bundle_kind": "configuration",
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
    try:
        from .tasks import publish as task_publish

        task = await task_publish.publish_task(
            kind="backup.create",
            title={"key": "task.title.backupCreate", "params": {}},
            started_by=principal.user_id or "admin",
            task_id=f"backup-create-{out['filename'][:32]}",
            tenant_id=tenant_id,
            state="running",
            leave=["page_ok"],
            audit=False,
        )
        await task_publish.complete_task(
            task["id"],
            result={"filename": out["filename"], "size_bytes": out["size_bytes"], "counts": out["counts"]},
            now={"key": "task.now.backupReady", "params": {"filename": out["filename"]}},
            tenant_id=tenant_id,
            audit=False,
        )
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: backup.create publish failed")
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

    async def perform() -> Path:
        return _resolve_backup_on_disk(name)

    path = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="backup_download",
        started_details={"filename": name},
        perform=perform,
        completed_details=lambda _p: {"filename": name},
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


class VerifyBody(BaseModel):
    """Verify request naming a backup file on disk (no writes)."""

    filename: str = Field(..., min_length=8, max_length=256)


@router.post("/backup/verify")
async def verify_backup(
    body: VerifyBody,
    request: Request = None,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Check schema + integrity for an on-disk backup. Never mutates Redis or the file.

    Audited via ``guarded_admin_change`` (started + completed). Completed row carries
    ``ok`` true/false; a failed verify also records ``reason``.
    """
    name = _safe_backup_basename(body.filename.strip())
    started = {"filename": name}

    async def perform() -> dict[str, Any]:
        try:
            path = _resolve_backup_on_disk(name)
            result = await verify_backup_file(path)
            return {"ok": True, "filename": name, "result": result}
        except HTTPException as exc:
            return {
                "ok": False,
                "filename": name,
                "reason": str(exc.detail),
                "_exc": exc,
            }

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="backup_verify",
        started_details=started,
        perform=perform,
        completed_details=lambda r: (
            {
                "filename": r["filename"],
                "ok": True,
                "integrity": (r.get("result") or {}).get("integrity"),
            }
            if r.get("ok")
            else {
                "filename": r["filename"],
                "ok": False,
                "reason": r.get("reason") or "verify failed",
            }
        ),
    )
    if not out.get("ok"):
        raise out["_exc"]
    result = out["result"]
    return {"status": "ok", "filename": name, **result}


@router.post("/backup/upload")
async def upload_backup(
    request: Request = None,
    file: UploadFile = File(...),
    principal: Identity = Depends(require_role("superadmin")),
):
    """Accept a ``.json.gz`` configuration backup into ``BACKUP_DIRECTORY`` (superadmin only).

    Caps compressed size, decompressed size (before JSON parse), and entry count. On any refuse,
    nothing is written under the backup directory.
    """
    raw_name = (file.filename or "").strip()
    name = _safe_backup_basename(Path(raw_name).name if raw_name else "")
    dest = Path(config.BACKUP_DIRECTORY) / name
    # Read compressed bytes with hard cap (+1 to detect overflow) before any decode.
    compressed = await file.read(BACKUP_UPLOAD_MAX_COMPRESSED_BYTES + 1)
    if len(compressed) > BACKUP_UPLOAD_MAX_COMPRESSED_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Upload exceeds compressed size cap ({BACKUP_UPLOAD_MAX_COMPRESSED_BYTES} bytes)",
        )
    if not compressed:
        raise HTTPException(status_code=400, detail="Empty upload")

    async def perform() -> dict[str, Any]:
        data, size_bytes, counts = await run_blocking(_upload_write, compressed, dest, name)
        meta = {
            "filename": name,
            "size_bytes": size_bytes,
            "created_at": datetime.now(timezone.utc),
            "created_by": principal.user_id,
            "uploaded": True,
            "counts": counts,
            "integrity_sha256": (data.get("integrity") or {}).get("sha256"),
            "bundle_kind": data.get("bundle_kind") or "configuration",
        }
        await database.backups_meta_collection.insert_one(meta)
        return {"filename": name, "size_bytes": size_bytes, "counts": counts}

    out = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="backup_upload",
        started_details={"filename": name, "bytes": len(compressed)},
        perform=perform,
        completed_details=lambda r: r,
    )
    return {
        "status": "uploaded",
        "filename": out["filename"],
        "size_bytes": out["size_bytes"],
        "counts": out.get("counts") or {},
    }


def _upload_write(compressed: bytes, dest: Path, name: str) -> tuple[dict[str, Any], int, dict[str, int]]:
    """Decompress, validate, and write ``dest``. Raises HTTPException; writes nothing on refuse."""
    try:
        raw = decompress_gzip_limited(
            compressed, max_decompressed=BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    data = _parse_backup_json(raw)
    entries = count_backup_entries(data)
    if entries > BACKUP_UPLOAD_MAX_ENTRIES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Upload exceeds entry-count cap ({BACKUP_UPLOAD_MAX_ENTRIES})",
        )
    rewritten: bytes | None = None
    if isinstance(data.get("integrity"), dict) and data["integrity"].get("sha256"):
        verify_backup_payload(data)
    else:
        if int(data.get("version", 0) or 0) != 1:
            raise HTTPException(status_code=400, detail="Unsupported backup version")
        rp = data.get("redis_policies")
        if not isinstance(rp, dict):
            raise HTTPException(status_code=400, detail="Invalid redis_policies in backup")
        try:
            _validated_policy_values(rp)
        except RestoreRefused as exc:
            raise HTTPException(status_code=400, detail=f"Invalid redis_policies: {exc}") from exc
        attach_backup_integrity(data)
        import gzip as _gzip

        rewritten = _gzip.compress(json.dumps(data, default=str).encode("utf-8"), compresslevel=6)

    counts: dict[str, int] = {}
    rp = data.get("redis_policies") if isinstance(data.get("redis_policies"), dict) else {}
    try:
        counts = _policy_counts(_validated_policy_values(rp))
    except RestoreRefused as exc:
        raise HTTPException(status_code=400, detail=f"Invalid redis_policies: {exc}") from exc

    backup_root = dest.parent
    backup_root.mkdir(parents=True, exist_ok=True)
    tmp = backup_root / f".{name}.tmp.{secrets.token_hex(6)}"
    try:
        tmp.write_bytes(rewritten if rewritten is not None else compressed)
        tmp.replace(dest)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return data, dest.stat().st_size, counts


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
    # Resolve + single capped read/verify happen inside perform so refusals are audited.
    started = {"filename": name}

    async def perform() -> dict[str, Any]:
        path = _resolve_backup_on_disk(name)
        data, warnings = await run_blocking(_load_backup_for_restore, path)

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
        manifest = data.get("manifest")
        expected = manifest.get("redis_policies") if isinstance(manifest, dict) else None
        if not isinstance(expected, dict):
            expected = None
            warnings.append(
                "This backup has no rule counts (made before r1.1.0): the count check against the manifest was skipped."
            )
        manifest_check = "passed" if expected is not None else "skipped"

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
            "manifest_check": manifest_check,
            "ai_guard_policy": "not_in_backup",
            "warnings": warnings,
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
            raise _PartialRestore(
                detail=(
                    "The allow and block lists were restored, but the AI policy in the backup was not: "
                    f"{type(ai_error).__name__}. Restore again or set the AI policy by hand."
                ),
                warnings=warnings,
            ) from ai_error
        return details

    try:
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
    except _PartialRestore as exc:
        # Same 500 and detail as before (trailed as failed); the answer also names what was never in it.
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "detail": exc.detail,
                "not_in_backup": list(NOT_IN_BACKUP),
                "warnings": [exc.detail, *exc.warnings, NOT_IN_BACKUP_WARNING],
            },
        )
    try:
        from .tasks import publish as task_publish

        task = await task_publish.publish_task(
            kind="backup.restore",
            title={"key": "task.title.backupRestore", "params": {"date": name}},
            started_by=principal.user_id or "admin",
            task_id=f"backup-restore-{name[:40]}",
            tenant_id="global",
            state="running",
            leave=["page_ok"],
            audit=False,
        )
        await task_publish.complete_task(
            task["id"],
            result={"filename": name, "counts": out["counts"]},
            now={"key": "task.now.restoreDone", "params": {}},
            tenant_id="global",
            audit=False,
        )
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: backup.restore publish failed")
    return {
        "status": "restored",
        "filename": name,
        "tenant_id": out["tenant_id"],
        "counts": out["counts"],
        "manifest_check": out["manifest_check"],
        "not_in_backup": list(NOT_IN_BACKUP),
        "warnings": [*(out.get("warnings") or []), NOT_IN_BACKUP_WARNING],
    }
