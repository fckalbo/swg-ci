"""Admin API: the upstream DNS resolvers the gateways use, read-only (C-04).

The forward-proxy resolvers are set on the host, not in the console: ``SWG_PROXY_DNS_RESOLVERS``
(process environment, then the stack ``.env``), else the host's upstream resolvers in
``/run/systemd/resolve/resolv.conf``. The host renderer writes the list in force to
``config/dynamic/proxy-dns.json``, which every sidecar mounts at ``/etc/envoy/dynamic`` and already
uses to render ``listeners.yaml`` (``proxy_dest_guard``). This API shows that file and tests a lookup
through the same resolvers. It does not save a list: an earlier console list lived in a Redis key
that no gateway read (broken-hunt C-04).

It also holds the internet check's addresses (W6F, superadmin): its own Redis key, not a DNS list.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from redis.exceptions import RedisError

from . import database, proxy_dest_guard
from . import upstream_probe as probe
from .admin_audit_chain import guarded_admin_change
from .auth import Identity, require_role
from .models import DnsVerifyRequest

logger = logging.getLogger(__name__)

router = APIRouter()

GUARD_FILE = proxy_dest_guard.SIDECAR_GUARD_FILE
CHANGE_HOW = (
    f"Set {proxy_dest_guard.ENV_RESOLVERS} (IPv4 addresses, comma-separated) in /opt/amastan/.env "
    "on the appliance, then restart amastan-stack. Without it the gateways use the host's upstream "
    f"resolvers in {proxy_dest_guard.SYSTEMD_RESOLV_CONF}."
)


def _resolvers_in_force() -> tuple[list[tuple[str, int]], str]:
    """``[(address, port)]`` and their source from the host-rendered guard; 503 when unreadable."""
    try:
        guard = proxy_dest_guard.load_guard_file(GUARD_FILE)
    except proxy_dest_guard.ProxyDestGuardError as exc:
        logger.warning("Name servers: cannot read the gateway resolver file: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"cannot read the resolvers the gateways use: {exc}",
        ) from exc
    pairs = [(str(r["address"]), int(r["port"])) for r in guard["resolvers"]]
    return pairs, str(guard.get("resolver_source") or "")


def _label(address: str, port: int) -> str:
    return address if port == 53 else f"{address}:{port}"


@router.get("/admin/network/dns")
async def dns_resolvers_get(principal: Identity = Depends(require_role("admin"))):
    """The forward-proxy resolvers in force (read-only) and how to change them."""
    _ = principal
    pairs, source = _resolvers_in_force()
    return {
        "resolvers": [_label(a, p) for a, p in pairs],
        "source": source,
        "read_only": True,
        "change_how": CHANGE_HOW,
    }


@router.post("/admin/network/dns/verify")
async def dns_verify(
    req: DnsVerifyRequest,
    principal: Identity = Depends(require_role("admin")),
):
    """Resolve ``req.hostname`` (A record) through the resolvers the gateways use."""
    import dns.exception
    import dns.nameserver
    import dns.resolver

    _ = principal
    pairs, _source = _resolvers_in_force()
    r = dns.resolver.Resolver(configure=False)
    try:
        r.nameservers = [dns.nameserver.Do53Nameserver(str(ipaddress.ip_address(a)), p) for a, p in pairs]
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="resolvers in force are not valid IPs"
        ) from exc

    host = req.hostname.strip().rstrip(".")
    try:
        answers = await asyncio.to_thread(r.resolve, host, "A")
        rr = [str(a) for a in answers]
        return {"ok": True, "hostname": host, "a_records": rr[:20], "resolver_count": len(pairs)}
    except dns.exception.DNSException as exc:
        return {"ok": False, "hostname": host, "detail": str(exc)}


# --- W6F round 2: the internet check's addresses (Health "Internet / upstream") ---------------------
# A site whose firewall blocks the default addresses got a false "Unreachable". A superadmin sets the
# TCP addresses and the DNS name here (Redis, read by every sidecar's prober on its next run); the
# console value overrides SWG_UPSTREAM_PROBE_*. Same rules as the environment: public IPv4 addresses
# with a port, a public name; never an address inside the network.

def _tenant(principal: Identity) -> str:
    """Normalize the JWT tenant id for audit entries (defaults to ``global``)."""
    return (principal.tenant_id or "global").strip() or "global"


_STORE_DOWN = {
    "code": "store_unavailable",
    "message": "The settings store (Redis) is not answering, so nothing was read or changed. Try again in a minute.",
}


class InternetCheckBody(BaseModel):
    tcp_targets: list[str] = Field(..., max_length=8)
    dns_name: str = Field(..., max_length=253)


class InternetCheckTestBody(BaseModel):
    tcp_targets: list[str] | None = Field(default=None, max_length=8)
    dns_name: str | None = Field(default=None, max_length=253)


def _checked_targets(raw: list[str]) -> list[str]:
    entries = [str(x).strip() for x in raw if str(x).strip()]
    if not entries:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "targets_empty", "message": "Enter at least one public address with a port, for example 9.9.9.9:443."},
        )
    refused = [e[:64] for e in entries if len(e) > 64 or not probe.parse_tcp_target_list([e])[0]]
    if refused:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "targets_refused",
                "refused": refused,
                "message": "Only public internet addresses with a port are checked (for example 9.9.9.9:443), "
                "never an address inside your network or a name.",
            },
        )
    return entries


def _checked_name(raw: str) -> str:
    name = probe.parse_dns_name(raw or "")
    if name is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "dns_name_refused",
                "message": "Enter a public name with a dot, not an address, for example example.com.",
            },
        )
    return name


def _store():
    if database.redis_client is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_STORE_DOWN)
    return database.redis_client


async def _console_value() -> dict | None:
    try:
        raw = await _store().get(probe.OVERRIDE_REDIS_KEY)
    except (RedisError, OSError) as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_STORE_DOWN) from exc
    if not raw:
        return None
    try:
        doc = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeError):
        doc = None
    return doc if isinstance(doc, dict) else {"tcp_targets": [], "dns_name": None}


async def _internet_check_payload() -> dict[str, Any]:
    doc = await _console_value()
    env = probe.Settings.from_env()
    if doc is not None:
        settings = probe.Settings.from_override(doc, interval_s=env.interval_s)
        source = "console"
        targets = list(settings.override["tcp_targets"])
    else:
        settings = env
        in_env = any(os.environ.get(n, "").strip() for n in ("SWG_UPSTREAM_PROBE_TCP_TARGETS", "SWG_UPSTREAM_PROBE_DNS_NAME"))
        source = "environment" if in_env else "default"
        targets = [f"{h}:{p}" for h, p in settings.tcp_targets]
    problems = list(settings.target_problems)
    if settings.dns_name is None:
        problems.append("the DNS name is not usable")
    return {
        "source": source,
        "tcp_targets": targets,
        "dns_name": settings.dns_name,
        "problems": problems,
        "default": {"tcp_targets": probe.DEFAULT_TCP_TARGETS.split(","), "dns_name": probe.DEFAULT_DNS_NAME},
        "updated_at": (doc or {}).get("updated_at"),
        "updated_by": (doc or {}).get("updated_by"),
    }


@router.get("/admin/network/internet-check")
async def internet_check_get(principal: Identity = Depends(require_role("superadmin"))):
    """The addresses the internet check uses, and where they come from (console, environment, default)."""
    return await _internet_check_payload()


@router.put("/admin/network/internet-check")
async def internet_check_put(
    body: InternetCheckBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Set the check's addresses and DNS name (overrides the environment). Written to the admin trail first."""
    targets = _checked_targets(body.tcp_targets)
    name = _checked_name(body.dns_name)
    client = _store()
    doc = {
        "tcp_targets": targets,
        "dns_name": name,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "updated_by": principal.user_id,
    }

    async def perform() -> dict:
        try:
            await client.set(probe.OVERRIDE_REDIS_KEY, json.dumps(doc, sort_keys=True))
        except (RedisError, OSError) as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_STORE_DOWN) from exc
        return doc

    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="internet_check_set",
        started_details={"tcp_targets": targets, "dns_name": name},
        perform=perform,
    )
    return await _internet_check_payload()


@router.delete("/admin/network/internet-check")
async def internet_check_reset(
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Remove the console value: the environment (or the default) applies again on the next run."""
    client = _store()

    async def perform() -> int:
        try:
            return int(await client.delete(probe.OVERRIDE_REDIS_KEY) or 0)
        except (RedisError, OSError) as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_STORE_DOWN) from exc

    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="internet_check_reset",
        started_details={},
        perform=perform,
        completed_details=lambda removed: {"removed": bool(removed)},
    )
    return await _internet_check_payload()


# W6F round 3 (review P3): a Test opens TCP connections to public addresses, so each one is in the admin
# trail (no trail, no Test) and an admin gets at most this many a minute.
TESTS_PER_MINUTE = 6
_TEST_RESULT_TEXT = {
    "reachable": "Reachable: an address took the connection and the DNS servers found the name.",
    "unreachable": "Unreachable: none of the addresses answered.",
    "dns_down": "DNS not answering: the addresses answered, but the DNS servers did not find the name.",
}
_NOT_SET_UP_TEXT = "Check not set up: no usable address or no DNS server list."


async def _test_rate_limit(principal: Identity) -> None:
    from .redis_rate_limit import redis_rate_limit_count

    user = (principal.user_id or "unknown").strip() or "unknown"
    try:
        count = await redis_rate_limit_count(f"internet_check_test_limit:{_tenant(principal)}:{user}", 60)
    except Exception as exc:  # noqa: BLE001 — no counter, no Test (fail closed)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_STORE_DOWN) from exc
    if count > TESTS_PER_MINUTE:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "test_rate_limited",
                "message": f"Too many tests: at most {TESTS_PER_MINUTE} a minute for each admin. Wait a minute, then test again.",
            },
        )


@router.post("/admin/network/internet-check/test")
async def internet_check_test(
    request: Request,
    body: InternetCheckTestBody | None = None,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Run one check now with the typed value (or the one in use): no Health state, no gauge; in the admin trail."""
    current = await _internet_check_payload()
    targets = _checked_targets(body.tcp_targets) if body and body.tcp_targets is not None else current["tcp_targets"]
    name = _checked_name(body.dns_name) if body and body.dns_name is not None else (current["dns_name"] or "")
    settings = probe.Settings.from_override(
        {"tcp_targets": targets, "dns_name": name}, interval_s=probe.DEFAULT_INTERVAL_S
    )
    await _test_rate_limit(principal)
    result = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="internet_check_test",
        started_details={"tcp_targets": list(targets), "dns_name": settings.dns_name},
        perform=lambda: probe.check_now(settings),
        completed_details=lambda r: {
            "result": r["state"],
            "result_text": _TEST_RESULT_TEXT.get(r["state"], _NOT_SET_UP_TEXT),
        },
    )
    return {**result, "tcp_targets": [f"{h}:{p}" for h, p in settings.tcp_targets], "dns_name": settings.dns_name}
