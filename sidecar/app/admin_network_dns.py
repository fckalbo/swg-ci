"""Admin API: the upstream DNS resolvers the gateways use, read-only (C-04).

The forward-proxy resolvers are set on the host, not in the console: ``SWG_PROXY_DNS_RESOLVERS``
(process environment, then the stack ``.env``), else the host's upstream resolvers in
``/run/systemd/resolve/resolv.conf``. The host renderer writes the list in force to
``config/dynamic/proxy-dns.json``, which every sidecar mounts at ``/etc/envoy/dynamic`` and already
uses to render ``listeners.yaml`` (``proxy_dest_guard``). This API shows that file and tests a lookup
through the same resolvers. It does not save a list: an earlier console list lived in a Redis key
that no gateway read (broken-hunt C-04).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging

from fastapi import APIRouter, Depends, HTTPException, status

from . import proxy_dest_guard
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
