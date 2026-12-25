
def _normalize_domain(domain: str) -> str:
    import idna
    d = (domain or "").strip().lower().rstrip(".")
    try:
        return idna.encode(d).decode("ascii")
    except idna.IDNAError:
        return d

"""Admin API: blocklist, overrides, audit log, and console user management."""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import logging
import secrets
import time
import urllib.parse
import uuid

import httpx
from .async_runtime import create_tracked_task
from .blocking_crypto import hash_password
from bson import ObjectId
from fastapi import APIRouter, Depends, File, Query, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from . import blocklist_local, config, database
from .admin_audit_chain import (
    AUDIT_CSV_HEADER,
    audit_entry_csv_row,
    list_audit_entries,
    list_recent_audit_entries,
    verify_audit_chain,
)
from .admin_session import (
    _session_user,
    cookie_settings,
    delete_admin_session,
    forget_session_user,
    mark_session_must_acknowledge,
    revoke_user_sessions,
)
from .audit_chain import write_audit_entry
from .auth import CONSOLE_ROLES, Identity, get_tenant_key, require_role
from .admin_rate_limit import enforce_admin_write_limit, with_write_limit
from .redis_call import redis_call
from .models import (
    AdminPasswordSetRequest,
    AdminUserCreateRequest,
    ConfirmAiBlockRequest,
    DomainRequest,
    OverrideRemoveRequest,
    TenantConfigRequest,
)
from .policy.cache_invalidation import invalidate_domain_cache_pattern
from .policy.set_pagination import paginate_redis_hash, paginate_redis_set
from .policy_set_export import iter_set_members_text
from .policy.tenant_config import get_tenant_fail_open, set_tenant_fail_open
from . import whitelist_manager
from .modules import require_module
from .workers.learner import request_manual_learner_run, run_manual_learner_if_leader
from .workers.domain_blocklist_feed import run_domain_blocklist_feed_once

logger = logging.getLogger(__name__)

router = APIRouter()

# Same object as auth.CONSOLE_ROLES — local account roles cannot drift (W4-R R2).
_ALLOWED_ADMIN_ROLES = CONSOLE_ROLES
_POLICY_PAGE_SIZES = frozenset({50, 100, 500, 1000})
# F-012: an admin manages admin and lower and grants no role above its own; only a superadmin
# touches a superadmin account.
_ROLE_RANK = {"auditor": 1, "policy_editor": 1, "soc_analyst": 1, "admin": 2, "superadmin": 3}


class AdminRolesSetRequest(BaseModel):
    """Body for ``PUT /admin/users/{username}/roles``."""

    roles: list[str] = Field(..., min_length=1, max_length=8)


class AdminDisabledSetRequest(BaseModel):
    """Body for ``PUT /admin/users/{username}/disabled`` (lock / unlock)."""

    disabled: bool


class BlocklistAddRequest(BaseModel):
    """Blocklist add; optional ``expires_at`` (ISO-8601) ends the entry automatically (W3-X)."""

    domain: str
    expires_at: str | None = None


class OverrideSetRequest(BaseModel):
    """Override set with optional expiry (W3-X)."""

    url: str
    verdict: str
    expires_at: str | None = None


class ExceptionAddRequest(BaseModel):
    """Unified allow/block/override add with optional expiry for the protect drawer (W3-X)."""

    kind: str  # allow | block | override
    domain: str
    verdict: str | None = None
    expires_at: str | None = None


# W11 s07a round 3b (FINDING W11-ALLOW-WRITE-BEFORE-EXPIRY-CHECK): the code of the 422 for an ``expires_at`` the
# write parser cannot read.
INVALID_EXPIRES_AT = "invalid_expires_at"


def _check_expires_at(expires_raw: str | None) -> None:
    """Refuse an ``expires_at`` that ``rule_expiry.parse_expires_at`` cannot read, before anything is written.

    The add routes wrote the entry (and its audit row and publish) first and only then the end time, so a bad value
    left a permanent rule behind a 500. Now it answers 422 ``invalid_expires_at`` and nothing is written.
    """
    from . import rule_expiry

    if expires_raw is None:
        return
    try:
        rule_expiry.parse_expires_at(expires_raw)
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail={
                "code": INVALID_EXPIRES_AT,
                "message": "expires_at is not a time: use ISO-8601 (for example 2026-12-31T18:00:00Z), or never.",
            },
        ) from None


def _role_rank(roles) -> int:
    return max((_ROLE_RANK.get(str(r).strip(), 0) for r in (roles or [])), default=0)


async def _refuse_user_change(
    principal: Identity,
    *,
    operation: str,
    username: str,
    reason: str,
    detail: str,
    status_code: int = status.HTTP_403_FORBIDDEN,
) -> None:
    """Audit the refusal (``admin.users.refused``), then answer (403, or 400 for self / last superadmin)."""
    await _write_audit_before(
        principal,
        "admin.users.refused",
        {"operation": operation, "username": username, "reason": reason, "tenant_id": _principal_tenant(principal)},
    )
    raise HTTPException(status_code=status_code, detail=detail)


async def _guard_user_change(
    principal: Identity,
    *,
    operation: str,
    username: str,
    target_roles=None,
    new_roles: list[str] | None = None,
) -> None:
    """F-012: refuse (and audit) a change to an account that outranks the caller, or a grant above it."""
    actor = _role_rank(principal.roles)
    if target_roles is not None and _role_rank(target_roles) > actor:
        await _refuse_user_change(
            principal,
            operation=operation,
            username=username,
            reason="target_outranks_actor",
            detail="Only a superadmin can change a superadmin account.",
        )
    if new_roles is not None and _role_rank(new_roles) > actor:
        await _refuse_user_change(
            principal,
            operation=operation,
            username=username,
            reason="grant_above_own_role",
            detail="You cannot grant a role above your own.",
        )


async def _enabled_superadmin_count() -> int:
    return int(
        await database.admin_users_collection.count_documents({"roles": "superadmin", "disabled": {"$ne": True}})
    )


async def _refuse_last_superadmin(principal: Identity, doc: dict, *, operation: str, username: str, detail: str) -> None:
    """400 (audited) when ``doc`` is the last enabled superadmin. Call under ``_account_change_lock``."""
    if "superadmin" in (doc.get("roles") or []) and not doc.get("disabled"):
        if await _enabled_superadmin_count() <= 1:
            await _refuse_user_change(
                principal,
                operation=operation,
                username=username,
                reason="last_superadmin",
                detail=detail,
                status_code=status.HTTP_400_BAD_REQUEST,
            )


# Review P2-1: count-then-write on the last superadmin is serialised by one Redis lock shared by
# every sidecar, around read, guard, count and write of each change that can remove an enabled
# superadmin (role change, lock, delete). Writes are also conditional on the roles the guard saw.
_ACCOUNT_LOCK_KEY = "swg:lock:admin_users"
_ACCOUNT_LOCK_TTL_SECONDS = 10
_ACCOUNT_LOCK_WAIT_SECONDS = 5.0
_ACCOUNT_LOCK_RELEASE_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
  return redis.call('del', KEYS[1])
else
  return 0
end
"""


@asynccontextmanager
async def _account_change_lock():
    """Hold the console-account lock; 409 when another change holds it longer than 5 s, 503 without Redis."""
    client = database.redis_client
    if client is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Account changes temporarily unavailable")
    token = secrets.token_hex(16)
    deadline = time.monotonic() + _ACCOUNT_LOCK_WAIT_SECONDS
    while True:
        try:
            got = await redis_call(client.set, _ACCOUNT_LOCK_KEY, token, ex=_ACCOUNT_LOCK_TTL_SECONDS, nx=True)
        except Exception as exc:
            logger.warning("Console account lock: Redis error", exc_info=True)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Account changes temporarily unavailable"
            ) from exc
        if got:
            break
        if time.monotonic() > deadline:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Another console account change is in progress; try again",
            )
        await asyncio.sleep(0.05)
    try:
        yield
    finally:
        try:
            await redis_call(client.eval, _ACCOUNT_LOCK_RELEASE_LUA, 1, _ACCOUNT_LOCK_KEY, token)
        except Exception:
            logger.warning("Console account lock not released (expires in %d s)", _ACCOUNT_LOCK_TTL_SECONDS, exc_info=True)


def _changed_meanwhile(result, attr: str = "matched_count") -> bool:
    """True when a conditional write matched nothing (the account changed after the guard read it)."""
    value = getattr(result, attr, None)
    try:
        return value is not None and int(value) == 0
    except (TypeError, ValueError):
        return False


_CHANGED_MEANWHILE = "The account changed while this request ran; reload and try again"


async def _end_user_sessions(username: str, *, except_session_id: str | None = None) -> int | None:
    """End every console session of ``username`` (F-034, F-086).

    The account write has already bumped ``auth_epoch``: if Redis fails here, each surviving
    session still ends on its next request once the 30 s user cache expires.
    ``except_session_id`` keeps one session (must-acknowledge recovery after same-step enrol).
    """
    try:
        return await revoke_user_sessions(username, except_session_id=except_session_id)
    except Exception:
        forget_session_user(username)
        logger.warning("Session revocation for %s failed; auth_epoch check ends them", username, exc_info=True)
        return None


def _paginate_sorted_domains(domains: set[str], page: int, page_size: int, q: str) -> tuple[list[str], int]:
    """Return a sorted, optionally filtered page of domain strings and the total match count."""
    qn = (q or "").strip().lower()
    items = sorted(domains)
    if qn:
        items = [d for d in items if qn in d.lower()]
    total = len(items)
    page = max(1, page)
    start = (page - 1) * page_size
    return items[start : start + page_size], total


def _principal_tenant(principal: Identity) -> str:
    """Normalize the JWT tenant id for Redis key scoping (defaults to ``global``)."""
    return (principal.tenant_id or "global").strip() or "global"


def _require_tenant_scope(principal: Identity, path_tenant_id: str) -> str:
    """Return normalized path tenant id; 403 unless principal matches or is superadmin."""
    tid = (path_tenant_id or "global").strip() or "global"
    roles = set(principal.roles or [])
    if "superadmin" in roles:
        return tid
    if _principal_tenant(principal) != tid:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied for this tenant",
        )
    return tid


async def _write_audit_before(
    principal: Identity,
    action: str,
    details: dict,
):
    """Append a tamper-evident audit row before a mutating admin action."""
    tenant = _principal_tenant(principal)
    await write_audit_entry(
        database.admin_audit_collection,
        database.admin_audit_meta_collection,
        {
            "user_id": principal.user_id,
            "tenant_id": tenant,
            "action": action,
            "details": details,
        },
    )


def _serialization_ready(doc: dict) -> dict:
    """Recursively convert Mongo types (ObjectId, datetime) to JSON-safe values."""

    def walk(obj):
        """Walk nested structures and stringify ObjectIds and datetimes."""
        if isinstance(obj, ObjectId):
            return str(obj)
        if isinstance(obj, datetime):
            return obj.isoformat()
        if isinstance(obj, dict):
            return {str(k): walk(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [walk(v) for v in obj]
        return obj

    return {k: walk(v) for k, v in doc.items()}


@router.get("/admin/blocklist")
async def get_blocklist_admin(
    principal: Identity = Depends(require_role("auditor")),
    page: int = Query(1, ge=1),
    page_size: int = Query(50),
    q: str = Query("", max_length=500),
):
    """List tenant blocklist domains with pagination and optional substring filter."""
    if page_size not in _POLICY_PAGE_SIZES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"page_size must be one of {sorted(_POLICY_PAGE_SIZES)}",
        )
    key = get_tenant_key("swg:blocklist", tenant_id=_principal_tenant(principal))
    domains, total, large = await paginate_redis_set(
        database.redis_client, key, page=page, page_size=page_size, q=q
    )
    out = {"domains": domains, "total": total, "page": page, "page_size": page_size}
    if large and not (q or "").strip():
        out["hint"] = (
            f"Large blocklist ({total} domains). Use the search box (q=) to filter."
        )
    return out


@router.post("/admin/blocklist/add")
async def add_blocklist(
    req: BlocklistAddRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Add one domain to the tenant blocklist set in Redis."""
    from . import rule_expiry

    domain = _normalize_domain(req.domain)
    tenant = _principal_tenant(principal)
    expires_raw = getattr(req, "expires_at", None)
    _check_expires_at(expires_raw)
    await _write_audit_before(
        principal,
        "blocklist_add",
        {"domain": domain, "tenant_id": tenant, "expires_at": expires_raw},
    )
    key = get_tenant_key("swg:blocklist", tenant_id=tenant)
    added = await database.redis_client.sadd(key, domain)
    if expires_raw:
        await rule_expiry.set_rule_expiry(tenant, "block", domain, expires_raw)
    if not added:
        return {"status": "already_present", "domain": domain, "idempotent": True, "expires_at": expires_raw}
    await invalidate_domain_cache_pattern(tenant, domain)
    if config.BLOCKLIST_LOCAL_ENABLED:
        blocklist_local.note_local_add(
            tenant,
            domain,
            generation=await blocklist_local._current_policy_generation(tenant),
        )
        await blocklist_local.publish_add(tenant, domain)
    return {"status": "added", "domain": domain, "expires_at": expires_raw}


@router.post("/admin/ai/confirm-block", dependencies=[require_module("ai-edge")])
async def confirm_ai_block(
    req: ConfirmAiBlockRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """D13: admin confirms an AI block — fetch page text and insert phishing embedding (audited)."""
    from .classifier_ml import milvus_learn_from_confirmed_block
    from .classifier_utils import sanitize_url_for_logging

    url = (req.url or "").strip()
    if not url:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="url required")
    tenant = _principal_tenant(principal)
    await _write_audit_before(
        principal,
        "ai_confirm_block",
        {"url": sanitize_url_for_logging(url), "tenant_id": tenant},
    )
    learn = await milvus_learn_from_confirmed_block(url, source="admin_confirm_block", tenant_id=tenant)
    top_status = "ok" if learn.get("status") == "inserted" else learn.get("status", "error")
    return {"status": top_status, "url": sanitize_url_for_logging(url), "milvus": learn}


@router.post("/admin/blocklist/remove")
async def remove_blocklist(req: DomainRequest, principal: Identity = Depends(with_write_limit("policy_editor"))):
    """Remove one domain from the tenant blocklist set in Redis."""
    from . import rule_expiry

    domain = _normalize_domain(req.domain)
    tenant = _principal_tenant(principal)
    await _write_audit_before(principal, "blocklist_remove", {"domain": domain, "tenant_id": tenant})
    await database.redis_client.srem(get_tenant_key("swg:blocklist", tenant_id=tenant), domain)
    await rule_expiry.clear_rule_expiry(tenant, "block", domain)
    # Read gen before/after invalidate so incremental remove can restamp when this
    # bump alone moved a current replica (W2-PF22 round 2); else leave stale.
    gen_before = await blocklist_local._current_policy_generation(tenant)
    await invalidate_domain_cache_pattern(tenant, domain)
    gen_after = await blocklist_local._current_policy_generation(tenant)
    if config.BLOCKLIST_LOCAL_ENABLED:
        # Fan out a remove (not only reload): every worker must clear the host on
        # its next Pub/Sub message; reload alone used to keep peer overlay as "pending" (N10).
        blocklist_local.note_local_remove(
            tenant, domain, gen_before=gen_before, gen_after=gen_after
        )
        await blocklist_local.publish_remove(
            tenant, domain, gen_before=gen_before, gen_after=gen_after
        )
    if config.EDGE_POLICY_ENABLED:
        from .edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant)
    return {"status": "removed", "domain": domain}


def _blocklist_job_key(job_id: str) -> str:
    return f"swg:admin:blocklist_feed_job:{job_id}"


async def _blocklist_job_save(job_id: str, payload: dict) -> None:
    if database.redis_client is None:
        return
    prev_raw = await database.redis_client.get(_blocklist_job_key(job_id))
    base: dict = {}
    if prev_raw:
        try:
            base = json.loads(prev_raw)
        except json.JSONDecodeError:
            base = {}
    base.update(payload)
    await database.redis_client.setex(_blocklist_job_key(job_id), 86400, json.dumps(base))


async def _blocklist_job_load(job_id: str) -> dict | None:
    if database.redis_client is None:
        return None
    raw = await database.redis_client.get(_blocklist_job_key(job_id))
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


async def _mirror_blocklist_task(
    *,
    kind: str,
    job_id: str,
    user_id: str,
    status: str,
    message: str | None,
    title_key: str,
    tenant_id: str,
) -> None:
    try:
        from .tasks.adapters import publish_job_as_task

        await publish_job_as_task(
            kind=kind,
            job_id=job_id,
            started_by=user_id or "admin",
            status=status,
            message=message,
            title_key=title_key,
            tenant_id=tenant_id,
        )
    except Exception:  # noqa: BLE001 — task mirror must not break the job API
        logger.exception("tasks adapter: mirror %s failed for %s", kind, job_id)


async def _run_blocklist_feed_job(job_id: str, tenant_id: str, user_id: str) -> None:
    try:
        await _blocklist_job_save(
            job_id,
            {
                "status": "running",
                "phase": "fetch",
                "message": "ingesting feeds",
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="intel.refresh",
            job_id=job_id,
            user_id=user_id,
            status="running",
            message="ingesting feeds",
            title_key="task.title.blocklistFeed",
            tenant_id=tenant_id,
        )
        merged = await run_domain_blocklist_feed_once(tenant_id)
        await _blocklist_job_save(
            job_id,
            {
                "status": "done",
                "phase": "done",
                "message": "ok",
                "tenant_id": tenant_id,
                "domains_merged": merged,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="intel.refresh",
            job_id=job_id,
            user_id=user_id,
            status="done",
            message="ok",
            title_key="task.title.blocklistFeed",
            tenant_id=tenant_id,
        )
        logger.info("Blocklist feed job %s done tenant=%s user=%s merged=%s", job_id, tenant_id, user_id, merged)
    except Exception as exc:
        logger.exception("Blocklist feed job %s failed", job_id)
        await _blocklist_job_save(
            job_id,
            {
                "status": "error",
                "phase": "error",
                "message": str(exc)[:800],
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="intel.refresh",
            job_id=job_id,
            user_id=user_id,
            status="error",
            message=str(exc)[:800],
            title_key="task.title.blocklistFeed",
            tenant_id=tenant_id,
        )


@router.post("/admin/blocklist/feed/refresh")
async def blocklist_feed_refresh(principal: Identity = Depends(with_write_limit("policy_editor"))):
    """Queue a domain blocklist feed ingestion job; poll ``GET .../feed/jobs/{job_id}``."""
    tenant = _principal_tenant(principal)
    job_id = str(uuid.uuid4())
    await _write_audit_before(
        principal,
        "blocklist_feed_refresh",
        {"tenant_id": tenant, "job_id": job_id},
    )
    await _blocklist_job_save(
        job_id,
        {
            "status": "queued",
            "phase": "queued",
            "message": "queued",
            "tenant_id": tenant,
            "requested_by": principal.user_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    try:
        from .tasks.adapters import publish_job_as_task

        await publish_job_as_task(
            kind="intel.refresh",
            job_id=job_id,
            started_by=principal.user_id or "admin",
            status="queued",
            title_key="task.title.blocklistFeed",
            tenant_id=tenant,
        )
    except Exception:  # noqa: BLE001 — task mirror must not break the job API
        logger.exception("tasks adapter: blocklist feed publish failed")
    create_tracked_task(
        _run_blocklist_feed_job(job_id, tenant, principal.user_id),
        name=f"blocklist_feed:{job_id}",
    )
    return {"job_id": job_id, "status": "queued"}


@router.get("/admin/blocklist/feed/jobs/{job_id}")
async def blocklist_feed_job_status(
    job_id: str,
    principal: Identity = Depends(require_role("auditor")),
):
    """Poll status for a domain blocklist feed refresh job."""
    data = await _blocklist_job_load(job_id.strip())
    if not data:
        raise HTTPException(status_code=404, detail="job not found or expired")
    if data.get("tenant_id") != _principal_tenant(principal):
        raise HTTPException(status_code=404, detail="job not found")
    return data


def _blocklist_tranco_job_key(job_id: str) -> str:
    return f"swg:admin:blocklist_tranco_job:{job_id}"


async def _blocklist_tranco_job_save(job_id: str, payload: dict) -> None:
    if database.redis_client is None:
        return
    prev_raw = await database.redis_client.get(_blocklist_tranco_job_key(job_id))
    base: dict = {}
    if prev_raw:
        try:
            base = json.loads(prev_raw)
        except json.JSONDecodeError:
            base = {}
    base.update(payload)
    await database.redis_client.setex(_blocklist_tranco_job_key(job_id), 86400, json.dumps(base))


async def _blocklist_tranco_job_load(job_id: str) -> dict | None:
    if database.redis_client is None:
        return None
    raw = await database.redis_client.get(_blocklist_tranco_job_key(job_id))
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


async def _run_blocklist_tranco_job(job_id: str, tenant_id: str, user_id: str) -> None:
    url = (config.WHITELIST_TRANCO_URL or "").strip()
    if not url:
        await _blocklist_tranco_job_save(
            job_id,
            {
                "status": "error",
                "phase": "config",
                "message": "WHITELIST_TRANCO_URL is not set",
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="list.import",
            job_id=job_id,
            user_id=user_id,
            status="error",
            message="WHITELIST_TRANCO_URL is not set",
            title_key="task.title.trancoRefresh",
            tenant_id=tenant_id,
        )
        return
    try:
        await _blocklist_tranco_job_save(
            job_id,
            {
                "status": "running",
                "phase": "download",
                "message": "downloading Tranco CSV",
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="list.import",
            job_id=job_id,
            user_id=user_id,
            status="running",
            message="downloading Tranco CSV",
            title_key="task.title.trancoRefresh",
            tenant_id=tenant_id,
        )
        timeout = httpx.Timeout(config.WHITELIST_TRANCO_HTTP_TIMEOUT_SECONDS, connect=30.0)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            n = await whitelist_manager.run_tranco_refresh_to_blocklist_redis(
                tenant_id=tenant_id,
                url=url,
                max_domains=config.WHITELIST_TRANCO_MAX_DOMAINS,
                max_bytes=config.WHITELIST_TRANCO_MAX_BYTES,
                client=client,
            )
        await _blocklist_tranco_job_save(
            job_id,
            {
                "status": "running",
                "phase": "fanout",
                "message": "refreshing local blocklist cache",
                "tenant_id": tenant_id,
                "domains_merged": n,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        if config.BLOCKLIST_LOCAL_ENABLED:
            await blocklist_local.refresh_tenant_from_redis(tenant_id)
            await blocklist_local.publish_reload(tenant_id)
        await _blocklist_tranco_job_save(
            job_id,
            {
                "status": "done",
                "phase": "done",
                "message": "ok",
                "tenant_id": tenant_id,
                "domains_merged": n,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="list.import",
            job_id=job_id,
            user_id=user_id,
            status="done",
            message="ok",
            title_key="task.title.trancoRefresh",
            tenant_id=tenant_id,
        )
        logger.info("Blocklist Tranco job %s done tenant=%s user=%s merged=%s", job_id, tenant_id, user_id, n)
    except Exception as exc:
        logger.exception("Blocklist Tranco job %s failed", job_id)
        await _blocklist_tranco_job_save(
            job_id,
            {
                "status": "error",
                "phase": "error",
                "message": str(exc)[:800],
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="list.import",
            job_id=job_id,
            user_id=user_id,
            status="error",
            message=str(exc)[:800],
            title_key="task.title.trancoRefresh",
            tenant_id=tenant_id,
        )


@router.get("/admin/blocklist/feed")
async def blocklist_feed_status(principal: Identity = Depends(require_role("auditor"))):
    """Block-list feed (ads / malware, e.g. StevenBlack): source, schedule, last run.
    Feed domains MERGE into your block list; your own entries are never removed."""
    from .workers.domain_blocklist_feed import feed_status

    out = await feed_status(_principal_tenant(principal))
    out["size"] = int(await database.redis_client.scard(get_tenant_key("swg:blocklist", tenant_id=_principal_tenant(principal))) or 0)
    return out


@router.post("/admin/blocklist/feed/refresh")
async def blocklist_feed_refresh(principal: Identity = Depends(with_write_limit("policy_editor"))):
    """Download the block-list feed now (background) and merge it into the block list."""
    from .workers.domain_blocklist_feed import run_domain_blocklist_feed_once

    tenant = _principal_tenant(principal)
    await _write_audit_before(principal, "blocklist_feed_refresh", {"tenant_id": tenant})
    create_tracked_task(run_domain_blocklist_feed_once(tenant), name=f"blocklist_feed_refresh_{tenant}")
    return {"status": "started"}


@router.post("/admin/blocklist/tranco/refresh")
async def blocklist_tranco_refresh(principal: Identity = Depends(with_write_limit("policy_editor"))):
    """Disabled: Tranco lists the most POPULAR sites — merging it into the block list would block
    Google, YouTube, banks… Use the block-list feed (/admin/blocklist/feed) for bad domains."""
    _ = principal
    raise HTTPException(
        status_code=410,
        detail="Tranco is a list of popular sites and must not be merged into the block list; "
        "use the block-list feed (ads / malware) instead.",
    )


@router.get("/admin/blocklist/tranco/jobs/{job_id}")
async def blocklist_tranco_job_status(
    job_id: str,
    principal: Identity = Depends(require_role("auditor")),
):
    """Poll status for a blocklist Tranco refresh job."""
    data = await _blocklist_tranco_job_load(job_id.strip())
    if not data:
        raise HTTPException(status_code=404, detail="job not found or expired")
    if data.get("tenant_id") != _principal_tenant(principal):
        raise HTTPException(status_code=404, detail="job not found")
    return data


def _blocklist_upload_job_key(job_id: str) -> str:
    return f"swg:admin:blocklist_upload_job:{job_id}"


async def _blocklist_upload_job_save(job_id: str, payload: dict) -> None:
    if database.redis_client is None:
        return
    prev_raw = await database.redis_client.get(_blocklist_upload_job_key(job_id))
    base: dict = {}
    if prev_raw:
        try:
            base = json.loads(prev_raw)
        except json.JSONDecodeError:
            base = {}
    base.update(payload)
    await database.redis_client.setex(_blocklist_upload_job_key(job_id), 86400, json.dumps(base))


async def _blocklist_upload_job_load(job_id: str) -> dict | None:
    if database.redis_client is None:
        return None
    raw = await database.redis_client.get(_blocklist_upload_job_key(job_id))
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


async def _run_blocklist_upload_job(job_id: str, tenant_id: str, text: str, replace: bool, user_id: str) -> None:
    try:
        await _blocklist_upload_job_save(
            job_id,
            {
                "status": "running",
                "phase": "redis_write",
                "message": "writing domains",
                "tenant_id": tenant_id,
                "replace": replace,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="list.import",
            job_id=job_id,
            user_id=user_id,
            status="running",
            message="writing domains",
            title_key="task.title.blocklistImport",
            tenant_id=tenant_id,
        )
        key = get_tenant_key("swg:blocklist", tenant_id=tenant_id)
        if replace:
            await database.redis_client.delete(key)
        n = 0
        batch: list[str] = []
        for line in text.splitlines():
            d = whitelist_manager.parse_domain_line(line) or whitelist_manager.parse_hosts_line(line)
            if not d:
                continue
            batch.append(d)
            if len(batch) >= 2000:
                await database.redis_client.sadd(key, *batch)
                n += len(batch)
                batch = []
        if batch:
            await database.redis_client.sadd(key, *batch)
            n += len(batch)
        if config.BLOCKLIST_LOCAL_ENABLED:
            await blocklist_local.refresh_tenant_from_redis(tenant_id)
            await blocklist_local.publish_reload(tenant_id)
        await _blocklist_upload_job_save(
            job_id,
            {
                "status": "done",
                "phase": "done",
                "message": "ok",
                "tenant_id": tenant_id,
                "lines_merged": n,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="list.import",
            job_id=job_id,
            user_id=user_id,
            status="done",
            message="ok",
            title_key="task.title.blocklistImport",
            tenant_id=tenant_id,
        )
        logger.info("Blocklist upload job %s done tenant=%s user=%s lines=%s", job_id, tenant_id, user_id, n)
    except Exception as exc:
        logger.exception("Blocklist upload job %s failed", job_id)
        await _blocklist_upload_job_save(
            job_id,
            {
                "status": "error",
                "phase": "error",
                "message": str(exc)[:800],
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_blocklist_task(
            kind="list.import",
            job_id=job_id,
            user_id=user_id,
            status="error",
            message=str(exc)[:800],
            title_key="task.title.blocklistImport",
            tenant_id=tenant_id,
        )


@router.get("/admin/blocklist/export")
async def blocklist_export(
    principal: Identity = Depends(require_role("auditor")),
):
    """Download tenant blocklist as plain text (one domain per line)."""
    tenant = _principal_tenant(principal)
    key = get_tenant_key("swg:blocklist", tenant_id=tenant)

    async def _body():
        async for chunk in iter_set_members_text(key):
            yield chunk.encode("utf-8")

    filename = f"blocklist-{tenant}.txt"
    return StreamingResponse(
        _body(),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/admin/blocklist/upload")
async def blocklist_upload(
    principal: Identity = Depends(with_write_limit("policy_editor")),
    file: UploadFile = File(...),
    replace: bool = Query(False, description="If true, delete the tenant blocklist set before merge."),
):
    """Upload UTF-8 domain list (background job). Poll GET /admin/blocklist/jobs/{job_id}."""
    raw = await file.read(config.WHITELIST_UPLOAD_MAX_BYTES + 1)
    if len(raw) > config.WHITELIST_UPLOAD_MAX_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds WHITELIST_UPLOAD_MAX_BYTES ({config.WHITELIST_UPLOAD_MAX_BYTES})",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="File must be valid UTF-8 text")
    tenant = _principal_tenant(principal)
    job_id = str(uuid.uuid4())
    await _write_audit_before(
        principal,
        "blocklist_upload",
        {
            "tenant_id": tenant,
            "job_id": job_id,
            "filename": (file.filename or "")[:256],
            "replace": replace,
            "bytes": len(raw),
        },
    )
    await _blocklist_upload_job_save(
        job_id,
        {
            "status": "queued",
            "phase": "queued",
            "message": "queued",
            "tenant_id": tenant,
            "filename": (file.filename or "")[:256],
            "replace": replace,
            "requested_by": principal.user_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    try:
        from .tasks.adapters import publish_job_as_task

        await publish_job_as_task(
            kind="list.import",
            job_id=job_id,
            started_by=principal.user_id or "admin",
            status="queued",
            title_key="task.title.blocklistImport",
            tenant_id=tenant,
        )
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: blocklist upload publish failed")
    create_tracked_task(
        _run_blocklist_upload_job(job_id, tenant, text, replace, principal.user_id),
        name=f"blocklist_upload:{job_id}",
    )
    return {"job_id": job_id, "status": "queued"}


@router.get("/admin/blocklist/jobs/{job_id}")
async def blocklist_upload_job_status(
    job_id: str,
    principal: Identity = Depends(require_role("auditor")),
):
    """Poll blocklist bulk-upload job status."""
    data = await _blocklist_upload_job_load(job_id.strip())
    if not data:
        data = await _blocklist_job_load(job_id.strip())
    if not data:
        raise HTTPException(status_code=404, detail="job not found or expired")
    if data.get("tenant_id") != _principal_tenant(principal):
        raise HTTPException(status_code=404, detail="job not found")
    return data


def extract_domain(input_str: str) -> str:
    """Normalize a URL or hostname to a lowercase host (no port)."""
    input_str = input_str.lower().strip()
    if input_str.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(input_str)
        return parsed.netloc.split(":")[0]
    return input_str


@router.get("/admin/overrides")
async def get_overrides(
    principal: Identity = Depends(require_role("auditor")),
    page: int = Query(1, ge=1),
    page_size: int = Query(50),
    q: str = Query("", max_length=500),
):
    """Return the tenant URL override map (domain → allow|block), paginated."""
    if page_size not in _POLICY_PAGE_SIZES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"page_size must be one of {sorted(_POLICY_PAGE_SIZES)}",
        )
    key = get_tenant_key("swg:overrides", tenant_id=_principal_tenant(principal))
    fields, total = await paginate_redis_hash(
        database.redis_client, key, page=page, page_size=page_size, q=q
    )
    return {"overrides": fields, "total": total, "page": page, "page_size": page_size}


@router.get("/admin/tenants/{tenant_id}/config")
async def get_tenant_config(
    tenant_id: str,
    principal: Identity = Depends(require_role("auditor")),
):
    """Return per-tenant runtime config (fail-open override)."""
    tid = _require_tenant_scope(principal, tenant_id)
    fail_open = await get_tenant_fail_open(tid)
    return {"tenant_id": tid, "fail_open": fail_open}


@router.put("/admin/tenants/{tenant_id}/config")
async def set_tenant_config(
    tenant_id: str,
    body: TenantConfigRequest,
    principal: Identity = Depends(with_write_limit("admin")),
):
    """Set per-tenant runtime config overrides."""
    tid = _require_tenant_scope(principal, tenant_id)
    if body.fail_open is None:
        raise HTTPException(status_code=400, detail="No config fields provided")
    await _write_audit_before(
        principal,
        "tenant_config_set",
        {"tenant_id": tid, "fail_open": body.fail_open},
    )
    await set_tenant_fail_open(tid, body.fail_open)
    return {"status": "updated", "tenant_id": tid, "fail_open": body.fail_open}


@router.post("/admin/override/set")
async def set_override(
    req: OverrideSetRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Set an allow, block, or rbi (Goblin hop isolation) override for a domain."""
    from . import rule_expiry

    domain = extract_domain(req.url)
    verdict = req.verdict.lower()
    if verdict not in ["allow", "block", "rbi"]:
        # 422, not 200 + "detail": callers must be able to tell a rejected override from a saved one.
        raise HTTPException(status_code=422, detail="verdict must be 'allow', 'block', or 'rbi'")
    tenant = _principal_tenant(principal)
    expires_raw = getattr(req, "expires_at", None)
    _check_expires_at(expires_raw)
    await _write_audit_before(
        principal,
        "override_set",
        {
            "domain": domain,
            "verdict": verdict,
            "raw_url": req.url,
            "tenant_id": tenant,
            "expires_at": expires_raw,
        },
    )
    await database.redis_client.hset(get_tenant_key("swg:overrides", tenant_id=tenant), domain, verdict)
    if expires_raw:
        await rule_expiry.set_rule_expiry(tenant, "override", domain, expires_raw)
    else:
        await rule_expiry.clear_rule_expiry(tenant, "override", domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    if config.EDGE_POLICY_ENABLED:
        from .edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant)
    return {"status": "set", "domain": domain, "verdict": verdict, "expires_at": expires_raw}


@router.post("/admin/override/remove")
async def remove_override(
    req: OverrideRemoveRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Remove a per-domain override for the URL given in the request body."""
    from . import rule_expiry

    domain = extract_domain(req.url)
    tenant = _principal_tenant(principal)
    await _write_audit_before(
        principal,
        "override_remove",
        {"domain": domain, "raw_url": req.url, "tenant_id": tenant},
    )
    await database.redis_client.hdel(get_tenant_key("swg:overrides", tenant_id=tenant), domain)
    await rule_expiry.clear_rule_expiry(tenant, "override", domain)
    await invalidate_domain_cache_pattern(tenant, domain)
    if config.EDGE_POLICY_ENABLED:
        from .edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant)
    return {"status": "removed", "domain": domain}


@router.post("/admin/exceptions/add")
async def add_exception(
    req: ExceptionAddRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Add an allow, block or override entry with optional ``expires_at`` (W3-X drawer)."""
    from . import rule_expiry, whitelist_local

    kind = (req.kind or "").strip().lower()
    if kind not in {"allow", "block", "override"}:
        raise HTTPException(status_code=422, detail="kind must be allow, block, or override")
    domain = _normalize_domain(req.domain)
    tenant = _principal_tenant(principal)
    expires_raw = req.expires_at
    _check_expires_at(expires_raw)
    if kind == "allow":
        await _write_audit_before(
            principal,
            "whitelist_add",
            {"domain": domain, "tenant_id": tenant, "expires_at": expires_raw},
        )
        await database.redis_client.sadd(get_tenant_key("swg:whitelist", tenant_id=tenant), domain)
        await whitelist_manager.note_manual_whitelist(tenant, add=[domain])
        await invalidate_domain_cache_pattern(tenant, domain)
        whitelist_local.note_local_add(
            tenant,
            domain,
            generation=await whitelist_local._current_policy_generation(tenant),
        )
        await whitelist_local.publish_add(tenant, domain)
        if expires_raw:
            await rule_expiry.set_rule_expiry(tenant, "allow", domain, expires_raw)
        return {"status": "added", "domain": domain, "kind": kind, "expires_at": expires_raw}
    if kind == "block":
        return await add_blocklist(
            BlocklistAddRequest(domain=domain, expires_at=expires_raw),
            principal,
        )
    verdict = (req.verdict or "allow").strip().lower()
    return await set_override(
        OverrideSetRequest(url=domain, verdict=verdict, expires_at=expires_raw),
        principal,
    )


@router.post("/admin/trigger-learner")
async def trigger_learner_endpoint(principal: Identity = Depends(with_write_limit("admin"))):
    """Queue a one-off learner run on the background leader (Redis flag + immediate run if leader)."""
    tenant = _principal_tenant(principal)
    await _write_audit_before(principal, "learner_trigger", {"tenant_id": tenant})
    if database.redis_client is None:
        raise HTTPException(status_code=503, detail="Redis unavailable")
    await request_manual_learner_run()
    if database.background_leader:
        create_tracked_task(run_manual_learner_if_leader(), name="learner_manual_trigger")
        return {"status": "learner triggered", "mode": "immediate", "note": "background leader executing now"}
    return {
        "status": "learner queued",
        "mode": "leader_pending",
        "note": "Queued for background leader; runs within one schedule interval",
    }


@router.get("/admin/auth-check")
async def admin_auth_check(principal: Identity = Depends(require_role("console"))):
    """Lightweight session probe for the admin console (roles echo).

    ``console`` is any role in ``CONSOLE_ROLES`` (including ``helpdesk`` / ``soc_analyst``)
    so every console role can hydrate the Admin UI session.
    """
    try:
        claims = principal.claims or {}
        # F-154: same 30 s session-user cache as revocation — never a direct Mongo read here.
        second_step_enrolled = False
        if claims.get("session_method") != "sso":
            try:
                account = await _session_user(principal.user_id)
                second_step_enrolled = bool((account or {}).get("second_step_enrolled"))
            except Exception:
                logger.warning("auth-check second_step_enrolled lookup failed", exc_info=True)
                second_step_enrolled = False
        return {
            "status": "ok",
            "authenticated": True,
            "roles": principal.roles,
            "username": principal.user_id,
            "tenant_id": principal.tenant_id or "global",
            # Session cookie only: ``sso`` or ``local``, and the name to show (SSO user id is the subject).
            "session_method": claims.get("session_method"),
            "display_name": claims.get("display_name") or principal.user_id,
            "must_acknowledge_recovery": bool(claims.get("must_acknowledge_recovery")),
            # F-154: fail closed in the UI when this is present and false.
            "second_step_enrolled": second_step_enrolled,
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("auth-check failed unexpectedly: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Auth check backend unavailable",
        ) from exc


@router.post("/admin/logout")
async def admin_logout(request: Request, response: Response):
    """Clear BFF HttpOnly session cookie (Path=/admin)."""
    session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip()
    if session_id:
        await delete_admin_session(session_id)
    if config.ADMIN_SESSION_COOKIE:
        response.delete_cookie(
            key=config.ADMIN_SESSION_COOKIE_NAME,
            path=config.ADMIN_SESSION_COOKIE_PATH,
        )
    return {"status": "logged_out"}


@router.get("/admin/audit")
async def audit_list(
    tenant_id: str | None = Query(
        None, description="Filter (admin/superadmin only; others scoped to JWT tenant)."
    ),
    limit: int = Query(200, ge=1, le=1000),
    after_seq: int | None = Query(None, ge=0, description="Return rows with seq greater than this."),
    action: str | None = Query(None, max_length=128, description="Exact action code filter."),
    admin: str | None = Query(None, max_length=256, description="Filter by admin user_id."),
    target: str | None = Query(None, max_length=512, description="Substring match on the change target."),
    principal: Identity = Depends(require_role("audit_reader")),
):
    """List tamper-evident audit entries with server paging and filters (F-055 / F-099)."""
    roles = set(principal.roles or [])
    if roles & {"superadmin", "admin"}:
        filt = tenant_id if tenant_id else None
    else:
        filt = _principal_tenant(principal)

    docs = await list_audit_entries(
        database.admin_audit_collection,
        after_seq=after_seq,
        limit=limit,
        tenant_id_filter=filt,
        action=(action or "").strip() or None,
        admin=(admin or "").strip() or None,
        target=(target or "").strip() or None,
    )
    return {"entries": [_serialization_ready(d) for d in docs]}


@router.get("/admin/audit/export.csv")
async def audit_export_csv(
    tenant_id: str | None = Query(None),
    after_seq: int | None = Query(None, ge=0),
    limit: int = Query(1000, ge=1, le=1000),
    action: str | None = Query(None, max_length=128),
    admin: str | None = Query(None, max_length=256),
    target: str | None = Query(None, max_length=512),
    principal: Identity = Depends(require_role("audit_reader")),
):
    """Stream the filtered trail as CSV evidence (C3 columns; F-099)."""
    import csv
    import io

    roles = set(principal.roles or [])
    if roles & {"superadmin", "admin"}:
        filt = tenant_id if tenant_id else None
    else:
        filt = _principal_tenant(principal)

    docs = await list_audit_entries(
        database.admin_audit_collection,
        after_seq=after_seq,
        limit=limit,
        tenant_id_filter=filt,
        action=(action or "").strip() or None,
        admin=(admin or "").strip() or None,
        target=(target or "").strip() or None,
    )

    buf = io.StringIO()
    from .csv_safe import csv_safe_row

    writer = csv.writer(buf)
    writer.writerow(AUDIT_CSV_HEADER)
    for row in docs:
        writer.writerow(csv_safe_row(audit_entry_csv_row(row)))

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="admin-audit.csv"'},
    )


@router.get("/admin/audit/verify")
async def audit_verify_chain(
    _principal: Identity = Depends(require_role("audit_reader")),
):
    """Verify the tamper-evident hash chain over ``swg.admin_audit`` (auditor and above).

    Also returns ``incomplete_started`` from meta (read-only) so Health can list unfinished
    changes without a second round-trip. Acknowledge stays superadmin + interactive.
    """
    from .audit_chain import _META_SINGLETON_ID

    ok, issues = await verify_audit_chain(database.admin_audit_collection)
    status = next(
        (i.get("status") for i in issues if isinstance(i, dict) and i.get("reason") == "_status"),
        None,
    )
    incomplete_started: list[dict] = []
    meta = database.admin_audit_meta_collection
    find_one = getattr(meta, "find_one", None) if meta is not None else None
    if find_one is not None:
        try:
            doc = await find_one({"_id": _META_SINGLETON_ID})
        except Exception:  # noqa: BLE001 — verify still returns ok/issues
            doc = None
        for item in list((doc or {}).get("incomplete_started") or []):
            if not isinstance(item, dict) or "seq" not in item:
                continue
            try:
                seq = int(item["seq"])
            except (TypeError, ValueError):
                continue
            incomplete_started.append(
                {
                    "seq": seq,
                    "action": str(item.get("action") or ""),
                    "at": item.get("at"),
                }
            )
    return {
        "ok": ok,
        "issues": issues,
        "status": status,
        "incomplete_started": incomplete_started,
    }


class AuditIncompleteAckBody(BaseModel):
    """Which unfinished changes are acknowledged; omitted = all of them."""

    seqs: list[int] | None = Field(default=None, max_length=1000)


@router.post("/admin/audit/incomplete/acknowledge")
async def audit_acknowledge_incomplete(
    request: Request,
    body: AuditIncompleteAckBody | None = None,
    principal: Identity = Depends(with_write_limit("superadmin")),
):
    """A superadmin, signed in at the console, confirms they have looked at the changes whose
    completion entry is missing. The acknowledgement is itself a signed trail entry; it is the
    only thing that clears the "trail incomplete" state. Never with an API token."""
    from .admin_audit_chain import acknowledge_incomplete_trail
    from .api_tokens import require_interactive_session

    require_interactive_session(principal)
    seqs = body.seqs if body is not None else None
    if seqs is not None and any(s < 1 for s in seqs):
        raise HTTPException(status_code=422, detail="seqs must be positive entry numbers")
    return await acknowledge_incomplete_trail(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        seqs=seqs,
    )


@router.get("/admin/users")
async def admin_users_list(
    principal: Identity = Depends(require_role("admin")),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    """List Mongo-backed console users (no password hashes), paginated."""
    skip = (page - 1) * page_size
    filt = {}
    total_count = await database.admin_users_collection.count_documents(filt)
    cursor = (
        database.admin_users_collection.find(filt)
        .sort("username", 1)
        .skip(skip)
        .limit(page_size)
    )
    users: list[dict] = []
    async for doc in cursor:
        enroll_by = doc.get("totp_enroll_by")
        users.append(
            {
                "username": doc.get("username"),
                "roles": list(doc.get("roles") or []),
                "created_at": doc.get("created_at").isoformat()
                if isinstance(doc.get("created_at"), datetime)
                else doc.get("created_at"),
                "created_by": doc.get("created_by"),
                "disabled": bool(doc.get("disabled")),
                "must_change_password": bool(doc.get("must_change_password")),
                "second_step_enrolled": bool((doc.get("totp_secret") or "").strip()),
                "second_step_enrol_by": float(enroll_by) if enroll_by is not None else None,
            }
        )
    return {"users": users, "total": len(users), "page": page, "page_size": page_size, "total_count": total_count}


@router.post("/admin/users")
async def admin_users_create(
    req: AdminUserCreateRequest,
    principal: Identity = Depends(with_write_limit("admin")),
):
    """Create a new console user with hashed password and role list."""
    roles = [str(r).strip() for r in req.roles if str(r).strip()]
    if not roles:
        raise HTTPException(status_code=400, detail="At least one role is required")
    bad = [r for r in roles if r not in _ALLOWED_ADMIN_ROLES]
    if bad:
        raise HTTPException(status_code=400, detail=f"Invalid roles: {bad}")
    uname = req.username.strip()
    await _guard_user_change(principal, operation="create", username=uname, new_roles=roles)

    existing = await database.admin_users_collection.find_one({"username": uname})
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists")

    try:
        from .licensing.seats import assert_seat_available

        await assert_seat_available(tenant_id=_principal_tenant(principal))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    from .password_policy import check_password_fields

    if msg := check_password_fields(req.password, uname):
        raise HTTPException(status_code=422, detail=msg)
    ph = await hash_password(req.password)
    now = datetime.now(timezone.utc)
    tenant = _principal_tenant(principal)
    await _write_audit_before(
        principal,
        "admin_user_create",
        {"username": uname, "roles": roles, "tenant_id": tenant},
    )
    doc: dict = {
        "username": uname,
        "password_hash": ph,
        "roles": roles,
        "created_by": principal.user_id,
        "created_at": now,
        # Never 0: a session left over from a deleted account of the same name stays dead,
        # and a token minted for that old account is not refreshed into this one (P3-1).
        "auth_epoch": time.time_ns() // 1_000_000,
        "auth_changed_at": time.time(),
    }
    from .console_security import two_step_signin_enabled

    if await two_step_signin_enabled() and (set(roles) & {"admin", "superadmin"}):
        doc["totp_enroll_by"] = time.time() + config.ADMIN_TOTP_ENROLL_DEADLINE_HOURS * 3600
    await database.admin_users_collection.insert_one(doc)
    return {"status": "created", "username": uname}


@router.put("/admin/users/{username}/password")
async def admin_users_set_password(
    username: str,
    req: AdminPasswordSetRequest,
    principal: Identity = Depends(with_write_limit("admin")),
):
    """Set ``password_hash`` for a Mongo-backed console user (same field as ``POST /admin/users``).

    F-012: only a superadmin resets a superadmin. F-034: ends every session of that user.
    The write lands only on the roles the guard saw (409 otherwise, review P2-1).
    """
    uname = username.strip()
    if not uname:
        raise HTTPException(status_code=400, detail="Invalid username")
    doc = await database.admin_users_collection.find_one({"username": uname})
    if not doc:
        raise HTTPException(status_code=404, detail="User not found")
    await _guard_user_change(principal, operation="password", username=uname, target_roles=doc.get("roles"))

    from .password_policy import check_password_fields

    if msg := check_password_fields(req.new_password, uname):
        raise HTTPException(status_code=422, detail=msg)
    ph = await hash_password(req.new_password)
    tenant = _principal_tenant(principal)
    await _write_audit_before(
        principal,
        "admin_user_password_set",
        {"username": uname, "tenant_id": tenant},
    )
    expires_at = time.time() + config.ADMIN_TEMP_PASSWORD_TTL_HOURS * 3600
    set_fields: dict = {
        "password_hash": ph,
        "auth_changed_at": time.time(),
        "must_change_password": True,
        "must_change_password_expires_at": expires_at,
    }
    from .console_security import two_step_signin_enabled

    if await two_step_signin_enabled() and ({str(r) for r in (doc.get("roles") or [])} & {"admin", "superadmin"}):
        set_fields["totp_enroll_by"] = time.time() + config.ADMIN_TOTP_ENROLL_DEADLINE_HOURS * 3600
    result = await database.admin_users_collection.update_one(
        {"username": uname, "roles": doc.get("roles")},
        {"$set": set_fields, "$inc": {"auth_epoch": 1}},
    )
    if _changed_meanwhile(result):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_CHANGED_MEANWHILE)
    from . import api_tokens

    await api_tokens.revoke_tokens_for_user(uname)
    revoked = await _end_user_sessions(uname)
    return {"status": "updated", "username": uname, "sessions_ended": revoked}


@router.put("/admin/users/{username}/roles")
async def admin_users_set_roles(
    username: str,
    req: AdminRolesSetRequest,
    principal: Identity = Depends(with_write_limit("admin")),
):
    """Replace a console user's roles (demote / promote); ends that user's sessions.

    F-012: only a superadmin re-roles a superadmin; nobody grants a role above their own;
    the last enabled superadmin keeps the role (under the account lock, review P2-1).
    """
    uname = username.strip()
    if not uname:
        raise HTTPException(status_code=400, detail="Invalid username")
    roles = list(dict.fromkeys(str(r).strip() for r in req.roles if str(r).strip()))
    if not roles:
        raise HTTPException(status_code=400, detail="At least one role is required")
    bad = [r for r in roles if r not in _ALLOWED_ADMIN_ROLES]
    if bad:
        raise HTTPException(status_code=400, detail=f"Invalid roles: {bad}")
    async with _account_change_lock():
        doc = await database.admin_users_collection.find_one({"username": uname})
        if not doc:
            raise HTTPException(status_code=404, detail="User not found")
        await _guard_user_change(
            principal, operation="roles", username=uname, target_roles=doc.get("roles"), new_roles=roles
        )
        if "superadmin" not in roles:
            await _refuse_last_superadmin(
                principal, doc, operation="roles", username=uname, detail="Cannot remove the last superadmin"
            )
        await _write_audit_before(
            principal,
            "admin_user_roles_set",
            {"username": uname, "roles": roles, "previous_roles": list(doc.get("roles") or []), "tenant_id": _principal_tenant(principal)},
        )
        result = await database.admin_users_collection.update_one(
            {"username": uname, "roles": doc.get("roles")},
            {"$set": {"roles": roles, "auth_changed_at": time.time()}, "$inc": {"auth_epoch": 1}},
        )
        if _changed_meanwhile(result):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_CHANGED_MEANWHILE)
    from . import api_tokens

    await api_tokens.revoke_tokens_for_user(uname)
    revoked = await _end_user_sessions(uname)
    return {"status": "updated", "username": uname, "roles": roles, "sessions_ended": revoked}


@router.put("/admin/users/{username}/disabled")
async def admin_users_set_disabled(
    username: str,
    req: AdminDisabledSetRequest,
    principal: Identity = Depends(with_write_limit("admin")),
):
    """Lock (``disabled: true``) or unlock a console user. Locking ends that user's sessions.

    F-012: only a superadmin locks a superadmin; nobody locks themselves or the last superadmin
    (under the account lock, review P2-1).
    """
    uname = username.strip()
    if not uname:
        raise HTTPException(status_code=400, detail="Invalid username")
    if req.disabled and uname == principal.user_id:
        await _refuse_user_change(
            principal,
            operation="disabled",
            username=uname,
            reason="self",
            detail="Cannot lock your own account",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    async with _account_change_lock():
        doc = await database.admin_users_collection.find_one({"username": uname})
        if not doc:
            raise HTTPException(status_code=404, detail="User not found")
        await _guard_user_change(principal, operation="disabled", username=uname, target_roles=doc.get("roles"))
        if req.disabled:
            await _refuse_last_superadmin(
                principal, doc, operation="disabled", username=uname, detail="Cannot lock the last superadmin"
            )
        await _write_audit_before(
            principal,
            "admin_user_lock" if req.disabled else "admin_user_unlock",
            {"username": uname, "tenant_id": _principal_tenant(principal)},
        )
        update: dict = {"$set": {"disabled": bool(req.disabled)}}
        if req.disabled:
            update["$set"]["auth_changed_at"] = time.time()
            update["$inc"] = {"auth_epoch": 1}
        result = await database.admin_users_collection.update_one({"username": uname, "roles": doc.get("roles")}, update)
        if _changed_meanwhile(result):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_CHANGED_MEANWHILE)
    revoked = await _end_user_sessions(uname) if req.disabled else None
    if not req.disabled:
        forget_session_user(uname)
    return {"status": "updated", "username": uname, "disabled": bool(req.disabled), "sessions_ended": revoked}


@router.delete("/admin/users/{username}")
async def admin_users_delete(
    username: str,
    principal: Identity = Depends(with_write_limit("admin")),
):
    """Delete a console user; refuses self-delete and last superadmin removal.

    F-012: only a superadmin deletes a superadmin. F-086: ends every session of that user.
    """
    uname = username.strip()
    if not uname:
        raise HTTPException(status_code=400, detail="Invalid username")
    if uname == principal.user_id:
        await _refuse_user_change(
            principal,
            operation="delete",
            username=uname,
            reason="self",
            detail="Cannot delete your own account",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    async with _account_change_lock():
        doc = await database.admin_users_collection.find_one({"username": uname})
        if not doc:
            raise HTTPException(status_code=404, detail="User not found")
        await _guard_user_change(principal, operation="delete", username=uname, target_roles=doc.get("roles"))
        await _refuse_last_superadmin(
            principal, doc, operation="delete", username=uname, detail="Cannot delete the last superadmin"
        )
        tenant = _principal_tenant(principal)
        await _write_audit_before(
            principal,
            "admin_user_delete",
            {"username": uname, "tenant_id": tenant},
        )
        result = await database.admin_users_collection.delete_one({"username": uname, "roles": doc.get("roles")})
        if _changed_meanwhile(result, "deleted_count"):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_CHANGED_MEANWHILE)
    from . import api_tokens

    await api_tokens.revoke_tokens_for_user(uname)
    revoked = await _end_user_sessions(uname)
    return {"status": "deleted", "username": uname, "sessions_ended": revoked}


@router.post("/admin/users/{username}/totp-reset")
async def admin_users_totp_reset(
    username: str,
    principal: Identity = Depends(with_write_limit("admin")),
):
    """Force TOTP re-enrolment for a console user (superadmin rule for superadmin accounts).

    The last enabled superadmin cannot be locked out by a second-step reset (P2-6).
    """
    from . import api_tokens
    from .api_tokens import require_interactive_session

    require_interactive_session(principal)
    uname = username.strip()
    async with _account_change_lock():
        doc = await database.admin_users_collection.find_one({"username": uname})
        if not doc:
            raise HTTPException(status_code=404, detail="User not found")
        await _guard_user_change(principal, operation="totp_reset", username=uname, target_roles=doc.get("roles"))
        await _refuse_last_superadmin(
            principal,
            doc,
            operation="totp_reset",
            username=uname,
            detail="Cannot reset the second step of the last superadmin",
        )
        await _write_audit_before(
            principal, "admin_user_totp_reset", {"username": uname, "tenant_id": _principal_tenant(principal)}
        )
        result = await database.admin_users_collection.update_one(
            {"username": uname, "roles": doc.get("roles")},
            {
                "$unset": {"totp_secret": "", "totp_recovery_hashes": "", "totp_enrolled_at": ""},
                "$set": {
                    "auth_changed_at": time.time(),
                    "totp_enroll_by": time.time() + config.ADMIN_TOTP_ENROLL_DEADLINE_HOURS * 3600,
                },
                "$inc": {"auth_epoch": 1},
            },
        )
        if _changed_meanwhile(result):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_CHANGED_MEANWHILE)
    await api_tokens.revoke_tokens_for_user(uname)
    revoked = await _end_user_sessions(uname)
    return {"status": "updated", "username": uname, "sessions_ended": revoked}


class ConsoleSecurityRequest(BaseModel):
    two_step_signin_enabled: bool
    # When turning on: a current code if already enrolled, or same-step enrolment fields.
    totp_code: str | None = None
    # Client-invented secrets are refused; use POST /admin/console-security/begin-enrolment.
    enrollment_secret: str | None = None
    enrollment_totp_code: str | None = None


_CONSOLE_ENROLL_PREFIX = "swg:console_totp_enroll:"


@router.get("/admin/console-security")
async def get_console_security(principal: Identity = Depends(require_role("admin"))):
    from .console_security import two_step_signin_enabled

    return {"two_step_signin_enabled": await two_step_signin_enabled()}


@router.post("/admin/console-security/begin-enrolment")
async def begin_console_security_enrolment(
    principal: Identity = Depends(with_write_limit("superadmin")),
):
    """Mint a pending authenticator secret for same-step enable (server-side only)."""
    from .api_tokens import require_interactive_session
    from .totp_auth import generate_totp_secret, otpauth_uri

    require_interactive_session(principal)
    if database.redis_client is None:
        raise HTTPException(status_code=503, detail="Session store temporarily unavailable")
    actor = await database.admin_users_collection.find_one({"username": principal.user_id})
    if not actor:
        raise HTTPException(status_code=401, detail="User no longer exists")
    if (actor.get("totp_secret") or "").strip():
        raise HTTPException(
            status_code=400,
            detail="Second step already enrolled; use your current one-time code to turn two-step on",
        )
    secret = generate_totp_secret()
    await database.redis_client.setex(f"{_CONSOLE_ENROLL_PREFIX}{principal.user_id}", 600, secret)
    return {
        "secret": secret,
        "otpauth_uri": otpauth_uri(secret=secret, username=principal.user_id),
    }


@router.get("/admin/console-security/pending-recovery")
async def get_console_security_pending_recovery(
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
):
    """F-152: re-show recovery codes for this must-acknowledge session only (≤ 10 min)."""
    from .api_tokens import require_interactive_session
    from .pending_recovery import get_pending_recovery

    require_interactive_session(principal)
    claims = principal.claims or {}
    if not claims.get("must_acknowledge_recovery"):
        raise HTTPException(status_code=404, detail="No pending recovery codes")
    session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip()
    codes = await get_pending_recovery(session_id) if session_id else None
    if not codes:
        raise HTTPException(status_code=404, detail="Recovery codes expired or unavailable")
    return {"recovery_codes": codes, "must_acknowledge": True}


class ConsoleSecurityReissueRequest(BaseModel):
    totp_code: str


def reissue_recovery_max_attempts() -> int:
    """``REISSUE_RECOVERY_MAX_ATTEMPTS`` clamped to ``[1, 10]`` (default 5).

    0, negative and non-numeric values fall back to 5; values above 10 clamp to 10.
    """
    import os

    raw = (os.getenv("REISSUE_RECOVERY_MAX_ATTEMPTS") or "5").strip()
    if not raw:
        return 5
    try:
        value = int(raw)
    except ValueError:
        return 5
    if value < 1:
        return 5
    return min(10, value)


def reissue_recovery_window_seconds() -> int:
    """``REISSUE_RECOVERY_WINDOW_SECONDS`` clamped to ``[60, 3600]`` (default 900).

    0, negative and non-numeric values fall back to 900; below 60 clamps to 60;
    above 3600 clamps to 3600.
    """
    import os

    raw = (os.getenv("REISSUE_RECOVERY_WINDOW_SECONDS") or "900").strip()
    if not raw:
        return 900
    try:
        value = int(raw)
    except ValueError:
        return 900
    if value < 1:
        return 900
    return max(60, min(3600, value))


@router.post("/admin/console-security/reissue-recovery")
async def reissue_console_security_pending_recovery(
    body: ConsoleSecurityReissueRequest,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
):
    """When pending codes are gone under must-ack: create new codes after TOTP re-auth."""
    from .api_tokens import require_interactive_session
    from .pending_recovery import delete_pending_recovery, store_pending_recovery
    from .redis_rate_limit import redis_rate_limit_count
    from .totp_auth import generate_recovery_codes, hash_recovery_codes, verify_totp
    from .totp_crypto import decrypt_totp_secret

    require_interactive_session(principal)
    claims = principal.claims or {}
    if not claims.get("must_acknowledge_recovery"):
        raise HTTPException(status_code=400, detail="No recovery acknowledgement pending")
    session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip()
    if not session_id:
        raise HTTPException(status_code=401, detail="Interactive session required")
    actor = await database.admin_users_collection.find_one({"username": principal.user_id})
    if not actor:
        raise HTTPException(status_code=401, detail="User no longer exists")
    stored = (actor.get("totp_secret") or "").strip()
    if not stored:
        raise HTTPException(status_code=400, detail="Second step is not enrolled")

    max_attempts = reissue_recovery_max_attempts()
    window_s = reissue_recovery_window_seconds()
    fail_key = f"swg:reissue_recovery_fail:{principal.user_id}"
    # Refuse before verifying when the window is already exhausted (C4 P4). The attempt limit is
    # the only brake on guessing a 6-digit code here: when the counter cannot be read or written
    # the request is refused (503), like sign-in during a Redis outage, never counted as zero
    # (CTO Wave 3 self-audit).
    unavailable = HTTPException(
        status_code=503,
        detail="Attempt counter temporarily unavailable; try again shortly",
    )
    if database.redis_client is None:
        raise unavailable
    try:
        prior_raw = await database.redis_client.get(fail_key)
        prior = int(prior_raw or 0)
    except Exception:
        logger.warning("reissue-recovery fail counter unreadable", exc_info=True)
        raise unavailable from None
    if prior >= max_attempts:
        raise HTTPException(
            status_code=429,
            detail="Too many failed reissue attempts; try again later",
        )

    plain = decrypt_totp_secret(stored)
    code = (body.totp_code or "").strip()
    if not code or not verify_totp(plain, code):
        try:
            await redis_rate_limit_count(fail_key, window_s)
        except Exception:
            logger.warning("reissue-recovery fail counter unavailable", exc_info=True)
            raise unavailable from None
        raise HTTPException(
            status_code=400,
            detail="Creating new recovery codes requires your current one-time code",
        )
    if database.redis_client is not None:
        try:
            await database.redis_client.delete(fail_key)
        except Exception:
            logger.warning("reissue-recovery fail counter clear failed", exc_info=True)
    recovery_out = generate_recovery_codes()
    recovery_hashes = await hash_recovery_codes(recovery_out)
    await database.admin_users_collection.update_one(
        {"username": principal.user_id},
        {
            "$set": {
                "totp_recovery_hashes": recovery_hashes,
                "auth_changed_at": time.time(),
            },
            "$inc": {"auth_epoch": 1},
        },
    )
    actor_after = await database.admin_users_collection.find_one({"username": principal.user_id})
    epoch = int((actor_after or {}).get("auth_epoch") or 0)
    # Keep must-ack on this session with the new auth epoch.
    await mark_session_must_acknowledge(session_id, auth_epoch=epoch)
    await delete_pending_recovery(session_id)
    await store_pending_recovery(session_id, recovery_out)
    return {"recovery_codes": recovery_out, "must_acknowledge": True}


@router.post("/admin/console-security/acknowledge-recovery")
async def acknowledge_console_security_recovery(
    request: Request,
    response: Response,
    principal: Identity = Depends(require_role("superadmin")),
):
    """After same-step enable: admin saved recovery codes → end the must-acknowledge session."""
    from .api_tokens import require_interactive_session
    from .pending_recovery import delete_pending_recovery, get_pending_recovery

    require_interactive_session(principal)
    claims = principal.claims or {}
    if not claims.get("must_acknowledge_recovery"):
        raise HTTPException(status_code=400, detail="No recovery acknowledgement pending")
    session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip()
    # Gate escape: do not clear must-ack when codes were never shown / already gone.
    pending = await get_pending_recovery(session_id) if session_id else None
    if not pending:
        raise HTTPException(
            status_code=400,
            detail="Recovery codes expired or unavailable; create new codes (reissue) before acknowledging",
        )
    await delete_pending_recovery(session_id)
    if session_id:
        await delete_admin_session(session_id, user_id=principal.user_id)
    try:
        await revoke_user_sessions(principal.user_id)
    except Exception:
        logger.warning("Session revocation after recovery ack failed for %s", principal.user_id, exc_info=True)
    if config.ADMIN_SESSION_COOKIE:
        response.delete_cookie(
            key=config.ADMIN_SESSION_COOKIE_NAME,
            path=config.ADMIN_SESSION_COOKIE_PATH,
        )
    return {"status": "acknowledged"}


@router.put("/admin/console-security")
async def set_console_security(
    body: ConsoleSecurityRequest,
    request: Request,
    principal: Identity = Depends(with_write_limit("superadmin")),
):
    """Toggle two-step sign-in. Only an interactive superadmin session; turning it on
    requires the actor to verify (or enrol) a second step in the same request (P2-6 / P0-3).

    Same-step enrolment keeps this one session alive as must-acknowledge until the admin
    saves the recovery codes (UI fix round 1).
    """
    from . import api_tokens
    from .api_tokens import require_interactive_session
    from .console_security import set_two_step_signin_enabled, two_step_signin_enabled
    from .totp_auth import generate_recovery_codes, hash_recovery_codes, verify_totp
    from .totp_crypto import decrypt_totp_secret, encrypt_totp_secret

    require_interactive_session(principal)
    currently = await two_step_signin_enabled()
    recovery_out: list[str] | None = None
    keep_session_id: str | None = None

    if body.two_step_signin_enabled and not currently:
        actor = await database.admin_users_collection.find_one({"username": principal.user_id})
        if not actor:
            raise HTTPException(status_code=401, detail="User no longer exists")
        stored = (actor.get("totp_secret") or "").strip()
        if stored:
            plain = decrypt_totp_secret(stored)
            code = (body.totp_code or "").strip()
            if not code or not verify_totp(plain, code):
                raise HTTPException(
                    status_code=400,
                    detail="Turning on two-step sign-in requires your current one-time code",
                )
        else:
            if (body.enrollment_secret or "").strip():
                raise HTTPException(
                    status_code=400,
                    detail="Client-supplied enrolment secrets are not accepted; call begin-enrolment",
                )
            if database.redis_client is None:
                raise HTTPException(status_code=503, detail="Session store temporarily unavailable")
            pending_key = f"{_CONSOLE_ENROLL_PREFIX}{principal.user_id}"
            secret = await database.redis_client.get(pending_key)
            code = (body.enrollment_totp_code or body.totp_code or "").strip()
            if not secret or not code or not verify_totp(str(secret), code):
                raise HTTPException(
                    status_code=400,
                    detail="Turning on two-step sign-in requires same-step enrolment (secret + code)",
                )
            await database.redis_client.delete(pending_key)
            recovery_out = generate_recovery_codes()
            recovery_hashes = await hash_recovery_codes(recovery_out)
            await database.admin_users_collection.update_one(
                {"username": principal.user_id},
                {
                    "$set": {
                        "totp_secret": encrypt_totp_secret(str(secret)),
                        "totp_recovery_hashes": recovery_hashes,
                        "totp_enrolled_at": time.time(),
                        "auth_changed_at": time.time(),
                    },
                    "$unset": {"totp_enroll_by": ""},
                    "$inc": {"auth_epoch": 1},
                },
            )
            await api_tokens.revoke_tokens_for_user(principal.user_id)
            keep_session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip() or None
            # Keep this session for acknowledgement; end any other sessions of the actor.
            await _end_user_sessions(principal.user_id, except_session_id=keep_session_id)

    if currently and not body.two_step_signin_enabled:
        # Turning off also needs an interactive session that passed the second step when on.
        actor = await database.admin_users_collection.find_one({"username": principal.user_id})
        stored = ((actor or {}).get("totp_secret") or "").strip()
        if stored:
            from .totp_crypto import decrypt_totp_secret as _dec

            plain = _dec(stored)
            code = (body.totp_code or "").strip()
            if not code or not verify_totp(plain, code):
                raise HTTPException(
                    status_code=400,
                    detail="Turning off two-step sign-in requires your current one-time code",
                )

    await _write_audit_before(
        principal,
        "console_security_set",
        {"two_step_signin_enabled": body.two_step_signin_enabled, "tenant_id": _principal_tenant(principal)},
    )
    enabled = await set_two_step_signin_enabled(body.two_step_signin_enabled)

    if enabled and not currently:
        # End every session and bearer JWT of accounts that now need a second step; revoke tokens.
        deadline = time.time() + config.ADMIN_TOTP_ENROLL_DEADLINE_HOURS * 3600
        async for doc in database.admin_users_collection.find({}):
            roles = {str(r).strip() for r in (doc.get("roles") or [])}
            if not (roles & {"admin", "superadmin"}):
                continue
            uname = str(doc.get("username") or "")
            if not uname:
                continue
            # Re-read enrolment state after same-step enrol above.
            fresh = await database.admin_users_collection.find_one({"username": uname}) or doc
            upd: dict = {"$set": {"auth_changed_at": time.time()}, "$inc": {"auth_epoch": 1}}
            if not (fresh.get("totp_secret") or "").strip():
                upd["$set"]["totp_enroll_by"] = deadline
            await database.admin_users_collection.update_one({"username": uname}, upd)
            if recovery_out is not None and uname == principal.user_id and keep_session_id:
                await _end_user_sessions(uname, except_session_id=keep_session_id)
                actor_after = await database.admin_users_collection.find_one({"username": uname})
                epoch = int((actor_after or {}).get("auth_epoch") or 0)
                await mark_session_must_acknowledge(keep_session_id, auth_epoch=epoch)
                from .pending_recovery import store_pending_recovery

                await store_pending_recovery(keep_session_id, recovery_out)
            else:
                await _end_user_sessions(uname)
        await api_tokens.revoke_tokens_for_totp_roles()

    out: dict = {"two_step_signin_enabled": enabled}
    if recovery_out is not None:
        out["recovery_codes"] = recovery_out
        out["must_acknowledge"] = True
    return out


@router.delete("/admin/users/{user_id}/sessions")
async def admin_user_sessions_end(
    user_id: str,
    principal: Identity = Depends(with_write_limit("superadmin")),
):
    """End every console session of a user now (local username or SSO subject); superadmin only.

    Review P2-3: cuts an SSO operator off at once, without waiting for the 5-minute IdP re-check.
    """
    uid = user_id.strip()
    if not uid:
        raise HTTPException(status_code=400, detail="Invalid user id")
    await _write_audit_before(
        principal,
        "admin_user_sessions_end",
        {"user_id": uid, "tenant_id": _principal_tenant(principal)},
    )
    try:
        ended = await revoke_user_sessions(uid)
    except Exception as exc:
        logger.warning("Ending the sessions of %s failed", uid, exc_info=True)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Session store temporarily unavailable") from exc
    return {"status": "ended", "user_id": uid, "sessions_ended": ended}


@router.delete("/admin/traffic-logs/{log_id}")
async def admin_traffic_log_delete(
    log_id: str,
    principal: Identity = Depends(require_role("policy_editor")),
):
    """Delete one Mongo classify audit row (``requests`` collection) with audit trail first."""
    await enforce_admin_write_limit(principal)
    if database.mongo_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")

    requests_coll = database.authenticated_collection("requests")
    if requests_coll is None:
        requests_coll = database.mongo_collection

    raw = (log_id or "").strip()
    if not raw:
        raise HTTPException(status_code=400, detail="Invalid log id")
    try:
        oid = ObjectId(raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="log_id must be a valid ObjectId hex") from exc

    doc = await requests_coll.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Traffic log not found")

    roles = set(principal.roles or [])
    doc_tenant = (doc.get("tenant_id") or "global").strip() or "global"
    if "superadmin" not in roles and doc_tenant != _principal_tenant(principal):
        raise HTTPException(status_code=403, detail="Access denied for this tenant")

    tenant = _principal_tenant(principal)
    await _write_audit_before(
        principal,
        "admin_traffic_log_delete",
        {
            "log_id": raw,
            "tenant_id": tenant,
            "url": (doc.get("url") or "")[:512],
            "verdict": doc.get("verdict"),
            "user_id": doc.get("user_id"),
        },
    )
    result = await requests_coll.delete_one({"_id": oid})
    if int(getattr(result, "deleted_count", 0) or 0) != 1:
        raise HTTPException(status_code=404, detail="Traffic log not found")
    return {"status": "deleted", "id": raw}


from .api_tokens import router as api_tokens_router

router.include_router(api_tokens_router)

