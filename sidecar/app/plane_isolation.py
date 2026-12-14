"""Plane isolation snapshot and proxy destination matching (roles, not lab IPs)."""

from __future__ import annotations

import ipaddress
import json
import logging
from urllib.parse import urlparse

from . import database
from .models.network_host import NetworkDesiredDocument, PlaneIsolationView

logger = logging.getLogger(__name__)

REDIS_KEY = "swg:plane_isolation"


def isolation_capability(doc: NetworkDesiredDocument | None) -> tuple[bool, str | None]:
    if doc is None:
        return False, "Set management and a distinct data interface first"
    if not (doc.data and doc.data.enabled):
        return False, "Isolated requires a distinct data interface"
    if doc.data.interface == doc.management.interface:
        return False, "Isolated requires distinct management and data interfaces"
    return True, None


def prefixes_from_interface(ipv4) -> list[str]:
    if ipv4 is None:
        return []
    addr = str(ipv4.address)
    plen = int(ipv4.prefix_length)
    out = [f"{addr}/32", f"{addr}/{plen}"]
    seen: set[str] = set()
    uniq: list[str] = []
    for item in out:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq


def prefixes_from_doc(doc: NetworkDesiredDocument | None) -> list[str]:
    if doc is None:
        return []
    return prefixes_from_interface(doc.management.ipv4)


def view_from_doc(doc: NetworkDesiredDocument | None, *, source: str) -> PlaneIsolationView:
    can, reason = isolation_capability(doc)
    if doc is None:
        return PlaneIsolationView(
            mode="linked",
            can_isolate=False,
            cannot_isolate_reason=reason,
            source=source,
        )
    data = doc.data
    data_enabled = bool(data and data.enabled)
    mgmt_addr = str(doc.management.ipv4.address) if doc.management.ipv4 else None
    data_addr = str(data.ipv4.address) if data_enabled and data and data.ipv4 else None
    return PlaneIsolationView(
        mode=doc.plane_isolation,
        can_isolate=can,
        cannot_isolate_reason=None if can else reason,
        management_interface=doc.management.interface,
        data_interface=data.interface if data_enabled and data else None,
        data_enabled=data_enabled,
        management_address=mgmt_addr,
        data_address=data_addr,
        management_prefixes=prefixes_from_doc(doc),
        source=source,
    )


def view_to_redis_payload(view: PlaneIsolationView) -> dict:
    return view.model_dump(mode="json")


async def persist_isolation_view(view: PlaneIsolationView) -> None:
    client = getattr(database, "redis_client", None)
    if client is None:
        return
    try:
        await client.set(REDIS_KEY, json.dumps(view_to_redis_payload(view)))
    except Exception:
        logger.warning("Failed to persist plane isolation snapshot", exc_info=True)


async def load_isolation_view() -> PlaneIsolationView:
    client = getattr(database, "redis_client", None)
    if client is None:
        return PlaneIsolationView(mode="linked", can_isolate=False, source="none")
    try:
        raw = await client.get(REDIS_KEY)
    except Exception:
        logger.warning("Failed to read plane isolation snapshot", exc_info=True)
        return PlaneIsolationView(mode="linked", can_isolate=False, source="none")
    if not raw:
        return PlaneIsolationView(mode="linked", can_isolate=False, source="none")
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        data = json.loads(raw)
        return PlaneIsolationView.model_validate(data)
    except (json.JSONDecodeError, ValueError):
        logger.warning("Invalid plane isolation snapshot in Redis")
        return PlaneIsolationView(mode="linked", can_isolate=False, source="none")


def hostname_from_url(url: str, hostname: str | None = None) -> str:
    host = (hostname or "").strip().lower().rstrip(".")
    if host:
        return host
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc or parsed.path
        host = netloc.split(":")[0].strip().lower().rstrip(".")
    except Exception:
        return ""
    return host


def host_in_prefixes(host: str, prefixes: list[str]) -> bool:
    if not host or not prefixes:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    for raw in prefixes:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if ip in network:
            return True
    return False


async def destination_is_management_plane(url: str, hostname: str | None = None) -> bool:
    """True when Isolated and the proxy destination is a management prefix."""
    view = await load_isolation_view()
    if view.mode != "isolated":
        return False
    host = hostname_from_url(url, hostname)
    return host_in_prefixes(host, view.management_prefixes)


def _management_console_addrs(view: PlaneIsolationView) -> set[str]:
    """Host /32 of the management console — not the whole management LAN."""
    addrs: set[str] = set()
    if view.management_address:
        addrs.add(str(view.management_address).strip())
    try:
        from . import config

        env_ip = (getattr(config, "SWG_MGMT_IP", "") or "").strip()
        if env_ip:
            addrs.add(env_ip)
    except Exception:
        pass
    return {a for a in addrs if a}


async def destination_is_linked_management_console(url: str, hostname: str | None = None) -> bool:
    """True when Linked (or isolation unset) and the destination is the Admin UI host.

    Hairpin through the data proxy must not send ``POST /api/auth/login`` to Triton;
    the phishing model scores that path ~1.0. Isolated mode still blocks via
    ``destination_is_management_plane``.
    """
    view = await load_isolation_view()
    if view.mode == "isolated":
        return False
    host = hostname_from_url(url, hostname)
    if not host:
        return False
    return host in _management_console_addrs(view)
