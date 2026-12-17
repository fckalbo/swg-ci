"""Admin API: operator DNS resolver list in Redis + Envoy hot restart hook."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError
from redis.exceptions import TimeoutError as RedisTimeoutError

from . import config, database
from .admin_audit_chain import append_admin_audit_entry
from .auth import Identity, require_role
from .models import DnsResolversPutRequest, DnsVerifyRequest

logger = logging.getLogger(__name__)

router = APIRouter()

DNS_REDIS_KEY = "swg:dns_resolvers"
DNS_UPDATED_KEY = "swg:dns_resolvers_updated_at"
DEFAULT_DNS_RESOLVERS = ["8.8.8.8", "1.1.1.1"]


async def ensure_bootstrap_dns_resolvers() -> None:
    """Seed default resolvers in Redis when unset (first boot / empty operator config)."""
    if database.redis_client is None:
        return
    try:
        existing = await database.redis_client.get(DNS_REDIS_KEY)
        if existing:
            return
        now = datetime.now(timezone.utc).isoformat()
        await database.redis_client.set(DNS_REDIS_KEY, json.dumps(DEFAULT_DNS_RESOLVERS))
        await database.redis_client.set(DNS_UPDATED_KEY, now)
        logger.info("Bootstrapped DNS resolvers in Redis: %s", DEFAULT_DNS_RESOLVERS)
    except (RedisConnectionError, RedisTimeoutError):
        # Redis not answering: the sidecar's start-up runs this again once it answers (redis_startup).
        raise
    except RedisError as exc:
        logger.warning("DNS resolver bootstrap skipped (Redis): %s", exc)


def _tenant(principal: Identity) -> str:
    """Normalize the JWT tenant id for audit entries (defaults to ``global``)."""
    return (principal.tenant_id or "global").strip() or "global"


def _normalize_resolvers(raw: list[str]) -> list[str]:
    """Validate and dedupe operator DNS resolver IP strings."""
    out: list[str] = []
    for x in raw:
        s = str(x).strip()
        if not s:
            continue
        try:
            ipaddress.ip_address(s)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"invalid resolver address: {s}",
            ) from exc
        out.append(s)
    if not out:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="at least one resolver required")
    return out


async def _envoy_hot_restart() -> list[dict[str, Any]]:
    """POST /restart on each configured Envoy admin URL (disruptive; use off-peak)."""
    results: list[dict[str, Any]] = []
    for base in config.ENVOY_ADMIN_URLS:
        url = f"{base.rstrip('/')}/restart"
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(url)
                results.append({"url": url, "status": resp.status_code, "ok": 200 <= resp.status_code < 300})
                if resp.status_code >= 400:
                    logger.warning("Envoy restart non-success: %s status=%s body=%s", url, resp.status_code, resp.text[:200])
        except (httpx.RequestError, httpx.HTTPStatusError, OSError) as exc:
            logger.warning("Envoy restart failed %s: %s", url, exc)
            results.append({"url": url, "status": None, "ok": False, "error": str(exc)})
    return results


@router.get("/admin/network/dns")
async def dns_resolvers_get(principal: Identity = Depends(require_role("admin"))):
    """Read operator-configured upstream DNS resolvers from Redis."""
    raw = await database.redis_client.get(DNS_REDIS_KEY)
    updated = await database.redis_client.get(DNS_UPDATED_KEY)
    if not raw:
        return {"resolvers": [], "updated_at": None}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"resolvers": [], "updated_at": updated, "warning": "invalid JSON in Redis; treating as empty"}
    if isinstance(data, list):
        return {"resolvers": [str(x) for x in data], "updated_at": updated}
    if isinstance(data, dict) and "resolvers" in data:
        return {"resolvers": list(data.get("resolvers") or []), "updated_at": data.get("updated_at") or updated}
    return {"resolvers": [], "updated_at": updated}


@router.put("/admin/network/dns")
async def dns_resolvers_put(
    req: DnsResolversPutRequest,
    principal: Identity = Depends(require_role("admin")),
):
    """Persist DNS resolvers to Redis and optionally trigger Envoy hot restart."""
    resolvers = _normalize_resolvers(req.resolvers)
    payload = json.dumps(resolvers)
    now = datetime.now(timezone.utc).isoformat()
    await database.redis_client.set(DNS_REDIS_KEY, payload)
    await database.redis_client.set(DNS_UPDATED_KEY, now)

    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="dns_resolvers_put",
        details={"resolvers": resolvers, "count": len(resolvers)},
    )

    restart_results: list[dict[str, Any]] = []
    if config.ENVOY_ADMIN_URLS:
        try:
            restart_results = await _envoy_hot_restart()
        except (httpx.RequestError, RedisError, OSError) as exc:
            logger.exception(
                "DNS PUT: Envoy hot restart helper failed (Redis update applied): %s",
                exc,
            )
    else:
        logger.info("ENVOY_ADMIN_URLS unset; skipping Envoy restart after DNS resolver update")

    return {
        "status": "saved",
        "resolvers": resolvers,
        "updated_at": now,
        "envoy_restart": restart_results,
    }


@router.post("/admin/network/dns/verify")
async def dns_verify(
    req: DnsVerifyRequest,
    principal: Identity = Depends(require_role("admin")),
):
    """Resolve ``req.hostname`` using the Redis-stored resolver list (A record smoke test)."""
    import dns.exception
    import dns.resolver

    raw = await database.redis_client.get(DNS_REDIS_KEY)
    if not raw:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="no DNS resolvers configured in Redis; PUT /admin/network/dns first",
        )
    try:
        resolvers = json.loads(raw)
        if not isinstance(resolvers, list) or not resolvers:
            raise ValueError("empty")
        resolvers = [str(x).strip() for x in resolvers if str(x).strip()]
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="invalid resolvers in Redis") from exc

    r = dns.resolver.Resolver(configure=False)
    try:
        r.nameservers = [str(ipaddress.ip_address(x)) for x in resolvers]
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="stored resolvers are not valid IPs") from exc

    host = req.hostname.strip().rstrip(".")
    try:
        answers = await asyncio.to_thread(r.resolve, host, "A")
        rr = [str(a) for a in answers]
        return {"ok": True, "hostname": host, "a_records": rr[:20], "resolver_count": len(resolvers)}
    except dns.exception.DNSException as exc:
        return {"ok": False, "hostname": host, "detail": str(exc)}
