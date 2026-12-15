"""Admin whitelist routes: CRUD, bulk upload, Tranco refresh jobs, job status."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import StreamingResponse

from . import config, database, whitelist_local, whitelist_manager
from .async_runtime import create_tracked_task, decode_tranco_zip, run_blocking
from .audit_chain import write_audit_entry
from .admin_identity import get_admin_identity
from .auth import Identity, get_tenant_key, require_role
from .admin_rate_limit import with_write_limit
from .models import DomainRequest
from .policy.cache_invalidation import invalidate_domain_cache_pattern
from .policy.set_pagination import paginate_redis_set
from .policy_set_export import iter_set_members_text

logger = logging.getLogger(__name__)

router = APIRouter()

_POLICY_PAGE_SIZES = frozenset({50, 100, 500, 1000})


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


async def require_auditor_or_policy_editor(identity: Identity = Depends(get_admin_identity)) -> Identity:
    """FastAPI dependency: auditor, policy_editor, admin, or superadmin."""
    roles = set(identity.roles or [])
    if roles & {"superadmin", "admin", "auditor", "policy_editor"}:
        return identity
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="insufficient role")


async def _write_audit_before(principal: Identity, action: str, details: dict) -> None:
    """Append a tamper-evident audit row before a mutating whitelist action."""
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


def _job_key(job_id: str) -> str:
    """Redis key for a background whitelist job status blob."""
    return f"swg:admin:whitelist_job:{job_id}"


async def _job_save(job_id: str, payload: dict[str, Any]) -> None:
    """Merge ``payload`` into the job record in Redis (24h TTL)."""
    if database.redis_client is None:
        return
    prev_raw = await database.redis_client.get(_job_key(job_id))
    base: dict[str, Any] = {}
    if prev_raw:
        try:
            base = json.loads(prev_raw)
        except json.JSONDecodeError:
            base = {}
    base.update(payload)
    base.setdefault("job_id", job_id)
    await database.redis_client.set(_job_key(job_id), json.dumps(base, default=str), ex=86400)


async def _job_load(job_id: str) -> dict[str, Any] | None:
    """Load a whitelist background job status dict from Redis, or ``None``."""
    if database.redis_client is None:
        return None
    raw = await database.redis_client.get(_job_key(job_id))
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


@router.get("/admin/whitelist")
async def get_whitelist_admin(
    principal: Identity = Depends(require_role("auditor")),
    page: int = Query(1, ge=1),
    page_size: int = Query(50),
    q: str = Query("", max_length=500),
):
    """List tenant whitelist domains with pagination and optional substring filter."""
    if page_size not in _POLICY_PAGE_SIZES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"page_size must be one of {sorted(_POLICY_PAGE_SIZES)}",
        )
    key = get_tenant_key("swg:whitelist", tenant_id=_principal_tenant(principal))
    domains, total, large = await paginate_redis_set(
        database.redis_client, key, page=page, page_size=page_size, q=q
    )
    out: dict[str, Any] = {"domains": domains, "total": total, "page": page, "page_size": page_size}
    if large and not (q or "").strip():
        out["hint"] = (
            f"Large whitelist ({total} domains). Use the search box (q=) to filter, "
            "or browse early pages only; listing avoids loading the full set into memory."
        )
    return out


@router.post("/admin/whitelist/add")
async def add_whitelist(
    req: DomainRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Add one domain to Redis, update local cache, and publish a peer reload."""
    domain = req.domain.lower().strip()
    tenant = _principal_tenant(principal)
    await _write_audit_before(principal, "whitelist_add", {"domain": domain, "tenant_id": tenant})
    await database.redis_client.sadd(get_tenant_key("swg:whitelist", tenant_id=tenant), domain)
    await whitelist_manager.note_manual_whitelist(tenant, add=[domain])  # your own entry: feeds never override it
    await invalidate_domain_cache_pattern(tenant, domain)
    whitelist_local.note_local_add(
        tenant,
        domain,
        generation=await whitelist_local._current_policy_generation(tenant),
    )
    await whitelist_local.publish_add(tenant, domain)
    return {"status": "added", "domain": domain}


@router.post("/admin/whitelist/remove")
async def remove_whitelist(
    req: DomainRequest,
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Remove one domain from Redis and fan out an incremental Pub/Sub remove."""
    domain = req.domain.lower().strip()
    tenant = _principal_tenant(principal)
    await _write_audit_before(principal, "whitelist_remove", {"domain": domain, "tenant_id": tenant})
    await database.redis_client.srem(get_tenant_key("swg:whitelist", tenant_id=tenant), domain)
    await whitelist_manager.note_manual_whitelist(tenant, remove=[domain])
    gen_before = await whitelist_local._current_policy_generation(tenant)
    await invalidate_domain_cache_pattern(tenant, domain)
    gen_after = await whitelist_local._current_policy_generation(tenant)
    # Incremental: do not SSCAN the full allow list for a single remove (P4 / attempt 8).
    # Restamp when this bump alone moved a current replica (W2-PF22 round 2).
    whitelist_local.note_local_remove(
        tenant, domain, gen_before=gen_before, gen_after=gen_after
    )
    await whitelist_local.publish_remove(
        tenant, domain, gen_before=gen_before, gen_after=gen_after
    )
    if config.EDGE_POLICY_ENABLED:
        from .edge_policy.hooks import schedule_edge_policy_rebuild

        schedule_edge_policy_rebuild(tenant)
    return {"status": "removed", "domain": domain}


async def _mirror_whitelist_task(
    *,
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
            kind="list.import",
            job_id=job_id,
            started_by=user_id or "admin",
            status=status,
            message=message,
            title_key=title_key,
            tenant_id=tenant_id,
        )
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: whitelist mirror failed for %s", job_id)


async def _run_tranco_job(job_id: str, tenant_id: str, user_id: str) -> None:
    """Background task: download Tranco list, merge into Redis, refresh local cache."""
    url = (config.WHITELIST_TRANCO_URL or "").strip()
    if not url:
        await _job_save(
            job_id,
            {
                "status": "error",
                "phase": "config",
                "message": "WHITELIST_TRANCO_URL is not set",
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_whitelist_task(
            job_id=job_id,
            user_id=user_id,
            status="error",
            message="WHITELIST_TRANCO_URL is not set",
            title_key="task.title.trancoRefresh",
            tenant_id=tenant_id,
        )
        return
    try:
        await _job_save(
            job_id,
            {
                "status": "running",
                "phase": "download",
                "message": "downloading",
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_whitelist_task(
            job_id=job_id,
            user_id=user_id,
            status="running",
            message="downloading",
            title_key="task.title.trancoRefresh",
            tenant_id=tenant_id,
        )
        timeout = httpx.Timeout(config.WHITELIST_TRANCO_HTTP_TIMEOUT_SECONDS, connect=30.0)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            n = await whitelist_manager.run_tranco_refresh_to_redis(
                tenant_id=tenant_id,
                url=url,
            max_domains=config.WHITELIST_TRANCO_MAX_DOMAINS,
            max_bytes=config.WHITELIST_TRANCO_MAX_BYTES,
            client=client,
            )
        await _job_save(
            job_id,
            {
                "status": "running",
                "phase": "fanout",
                "message": "refreshing local cache and publishing",
                "tenant_id": tenant_id,
                "domains_merged": n,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await whitelist_local.refresh_tenant_from_redis(tenant_id)
        await whitelist_local.publish_reload(tenant_id)
        await _job_save(
            job_id,
            {
                "status": "done",
                "phase": "done",
                "message": "ok",
                "tenant_id": tenant_id,
                "domains_merged": n,
                # Tranco portion replaced; your own entries kept (whitelist_manager.sync_tranco_into_whitelist)
                "domains_removed": whitelist_manager.LAST_TRANCO_STATS.get("removed", 0),
                "tranco_size": whitelist_manager.LAST_TRANCO_STATS.get("tranco", 0),
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_whitelist_task(
            job_id=job_id,
            user_id=user_id,
            status="done",
            message="ok",
            title_key="task.title.trancoRefresh",
            tenant_id=tenant_id,
        )
        logger.info("Tranco whitelist job %s done tenant=%s user=%s merged=%s", job_id, tenant_id, user_id, n)
    except Exception as exc:
        logger.exception("Tranco whitelist job %s failed", job_id)
        await _job_save(
            job_id,
            {
                "status": "error",
                "phase": "error",
                "message": str(exc)[:800],
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_whitelist_task(
            job_id=job_id,
            user_id=user_id,
            status="error",
            message=str(exc)[:800],
            title_key="task.title.trancoRefresh",
            tenant_id=tenant_id,
        )


@router.post("/admin/whitelist/tranco/refresh")
async def whitelist_tranco_refresh(
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Queue a long-running Tranco download + Redis merge; poll ``GET .../jobs/{job_id}``."""
    tenant = _principal_tenant(principal)
    job_id = str(uuid.uuid4())
    await _write_audit_before(
        principal,
        "whitelist_tranco_refresh",
        {"tenant_id": tenant, "job_id": job_id},
    )
    await _job_save(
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
            kind="list.import",
            job_id=job_id,
            started_by=principal.user_id or "admin",
            status="queued",
            title_key="task.title.trancoRefresh",
            tenant_id=tenant,
        )
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: tranco publish failed")
    create_tracked_task(
        _run_tranco_job(job_id, tenant, principal.user_id),
        name=f"whitelist_tranco:{job_id}",
    )
    return {"job_id": job_id, "status": "queued"}


async def _run_upload_job(job_id: str, tenant_id: str, text: str, replace: bool, user_id: str) -> None:
    """Background task: parse uploaded lines, merge into Redis, refresh local cache."""
    try:
        await _job_save(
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
        await _mirror_whitelist_task(
            job_id=job_id,
            user_id=user_id,
            status="running",
            message="writing domains",
            title_key="task.title.listImport",
            tenant_id=tenant_id,
        )
        n = await whitelist_manager.merge_domain_lines_into_redis(tenant_id, text.splitlines(), replace=replace)
        await _job_save(
            job_id,
            {
                "status": "running",
                "phase": "fanout",
                "message": "refreshing local cache and publishing",
                "tenant_id": tenant_id,
                "lines_merged": n,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await whitelist_local.refresh_tenant_from_redis(tenant_id)
        await whitelist_local.publish_reload(tenant_id)
        await _job_save(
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
        await _mirror_whitelist_task(
            job_id=job_id,
            user_id=user_id,
            status="done",
            message="ok",
            title_key="task.title.listImport",
            tenant_id=tenant_id,
        )
        logger.info("Whitelist upload job %s done tenant=%s user=%s lines=%s", job_id, tenant_id, user_id, n)
    except Exception as exc:
        logger.exception("Whitelist upload job %s failed", job_id)
        await _job_save(
            job_id,
            {
                "status": "error",
                "phase": "error",
                "message": str(exc)[:800],
                "tenant_id": tenant_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        await _mirror_whitelist_task(
            job_id=job_id,
            user_id=user_id,
            status="error",
            message=str(exc)[:800],
            title_key="task.title.listImport",
            tenant_id=tenant_id,
        )


@router.post("/admin/whitelist/upload")
async def whitelist_upload(
    principal: Identity = Depends(with_write_limit("policy_editor")),
    file: UploadFile = File(...),
    replace: bool = Query(False, description="If true, delete the tenant whitelist set before merge."),
):
    """
    Upload a UTF-8 text file (one domain per line, or Tranco ``rank,domain`` CSV rows).
    Large files are processed in a background task; poll ``GET /admin/whitelist/jobs/{job_id}``.
    """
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
        "whitelist_upload",
        {
            "tenant_id": tenant,
            "job_id": job_id,
            "filename": (file.filename or "")[:256],
            "replace": replace,
            "bytes": len(raw),
        },
    )
    await _job_save(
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
            title_key="task.title.listImport",
            tenant_id=tenant,
        )
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: whitelist upload publish failed")
    create_tracked_task(
        _run_upload_job(job_id, tenant, text, replace, principal.user_id),
        name=f"whitelist_upload:{job_id}",
    )
    return {"job_id": job_id, "status": "queued"}


@router.get("/admin/whitelist/jobs/{job_id}")
async def whitelist_job_status(
    job_id: str,
    principal: Identity = Depends(require_auditor_or_policy_editor),
):
    """Poll status for a Tranco refresh or bulk-upload background job."""
    data = await _job_load(job_id.strip())
    if not data:
        raise HTTPException(status_code=404, detail="job not found or expired")
    if data.get("tenant_id") != _principal_tenant(principal):
        raise HTTPException(status_code=404, detail="job not found")
    return data


@router.get("/admin/whitelist/export")
async def whitelist_export(
    principal: Identity = Depends(require_role("auditor")),
):
    """Download tenant whitelist as plain text (one domain per line)."""
    tenant = _principal_tenant(principal)
    key = get_tenant_key("swg:whitelist", tenant_id=tenant)

    async def _body():
        async for chunk in iter_set_members_text(key):
            yield chunk.encode("utf-8")

    filename = f"whitelist-{tenant}.txt"
    return StreamingResponse(
        _body(),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/admin/whitelist/tranco/download")
async def whitelist_tranco_download(
    principal: Identity = Depends(require_role("auditor")),
):
    """Fetch Tranco CSV (from WHITELIST_TRANCO_URL) without merging into Redis."""
    url = (config.WHITELIST_TRANCO_URL or "").strip()
    if not url:
        raise HTTPException(status_code=503, detail="WHITELIST_TRANCO_URL is not set")
    timeout = httpx.Timeout(config.WHITELIST_TRANCO_HTTP_TIMEOUT_SECONDS, connect=30.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        body = await whitelist_manager.fetch_url_bytes_capped(
            client,
            url,
            max_bytes=config.WHITELIST_TRANCO_MAX_BYTES,
        )
    if url.lower().endswith(".zip"):
        text = await run_blocking(decode_tranco_zip, body)
        payload = text.encode("utf-8")
        media = "text/csv; charset=utf-8"
        filename = "tranco-top-1m.csv"
    else:
        payload = body
        media = "application/octet-stream"
        filename = "tranco-list.dat"
    return StreamingResponse(
        iter([payload]),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
