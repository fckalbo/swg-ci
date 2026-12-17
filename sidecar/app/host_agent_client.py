"""Async client for the privileged host-network agent (Unix domain socket)."""

from __future__ import annotations

import logging
import time
from typing import Any, AsyncIterator

import httpx

from . import config
from .models.network_host import (
    HostInterfaceStatusResponse,
    InterfaceSummary,
    NetworkDesiredDocument,
    NetworkStatusResponse,
)

logger = logging.getLogger(__name__)

_AGENT_TIMEOUT = httpx.Timeout(30.0, connect=2.0)
_AGENT_BASE = "http://ai-swg-host-agent"
_TOKEN_HEADER = "X-SWG-Host-Agent-Token"


def _uds_transport() -> httpx.AsyncHTTPTransport:
    return httpx.AsyncHTTPTransport(uds=config.SWG_HOST_AGENT_SOCKET)


def _agent_token() -> str:
    path = config.SWG_HOST_AGENT_TOKEN_FILE
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read(256).strip()
        except OSError:
            return ""
    return config.SWG_HOST_AGENT_TOKEN


def _agent_headers() -> dict[str, str]:
    token = _agent_token()
    if token:
        return {_TOKEN_HEADER: token}
    return {}


async def _agent_request(
    method: str,
    path: str,
    json_body: dict | None = None,
    *,
    timeout: httpx.Timeout | float | None = None,
) -> dict[str, Any]:
    async with httpx.AsyncClient(
        transport=_uds_transport(),
        base_url=_AGENT_BASE,
        timeout=timeout if timeout is not None else _AGENT_TIMEOUT,
        headers=_agent_headers(),
    ) as client:
        resp = await client.request(method, path, json=json_body)
        resp.raise_for_status()
        return resp.json()


async def fetch_host_interface() -> HostInterfaceStatusResponse:
    """Read current host NIC configuration via the host agent (never shells out from sidecar)."""
    try:
        payload = await _agent_request("GET", "/v1/interface")
        return HostInterfaceStatusResponse.model_validate(payload)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        logger.warning("Host agent interface read failed (%s): %s", config.SWG_HOST_AGENT_SOCKET, exc)
        return HostInterfaceStatusResponse(
            interface="—",
            dhcp4=False,
            dhcp6=False,
            ipv4=None,
            ipv6=None,
            agent_reachable=False,
            source="unavailable",
        )


async def fetch_network_status() -> NetworkStatusResponse:
    if not (config.SWG_HOST_AGENT_PRESENT and config.SWG_HOST_AGENT_NETWORK):
        # Setup configured the network before the stack started and no agent owns it (the
        # appliance's R1 agent has no network API). agent_reachable=False: no network agent.
        return NetworkStatusResponse(state="CONFIGURED", setup_required=False, agent_reachable=False)
    try:
        payload = await _agent_request("GET", "/v1/network/status")
        return NetworkStatusResponse.model_validate(payload)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        logger.warning("Host agent status read failed (%s): %s", config.SWG_HOST_AGENT_SOCKET, exc)
        return NetworkStatusResponse(
            state="FACTORY",
            setup_required=True,
            agent_reachable=False,
        )


async def fetch_interfaces() -> list[InterfaceSummary]:
    try:
        payload = await _agent_request("GET", "/v1/interfaces")
        return [InterfaceSummary.model_validate(item) for item in payload]
    except (httpx.HTTPError, OSError, ValueError) as exc:
        logger.warning("Host agent interfaces read failed: %s", exc)
        return []


async def put_network_desired(doc: NetworkDesiredDocument) -> NetworkDesiredDocument:
    payload = await _agent_request("POST", "/v1/network/desired", doc.model_dump(mode="json"))
    return NetworkDesiredDocument.model_validate(payload)


async def apply_network() -> dict[str, Any]:
    return await _agent_request("POST", "/v1/network/apply")


async def confirm_network() -> dict[str, Any]:
    return await _agent_request("POST", "/v1/network/confirm")


async def rollback_network() -> dict[str, Any]:
    return await _agent_request("POST", "/v1/network/rollback")


async def fetch_network_applied() -> NetworkDesiredDocument | None:
    try:
        payload = await _agent_request("GET", "/v1/network/applied")
        return NetworkDesiredDocument.model_validate(payload)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            return None
        raise
    except (httpx.HTTPError, OSError, ValueError) as exc:
        logger.warning("Host agent applied network read failed: %s", exc)
        return None


def _is_missing_network_doc(exc: httpx.HTTPStatusError) -> bool:
    """404 = no doc yet. 405 = older host-agent only exposed POST /v1/network/desired."""
    return exc.response.status_code in (404, 405)


async def fetch_network_desired() -> NetworkDesiredDocument | None:
    try:
        payload = await _agent_request("GET", "/v1/network/desired")
        return NetworkDesiredDocument.model_validate(payload)
    except httpx.HTTPStatusError as exc:
        if _is_missing_network_doc(exc):
            return None
        raise
    except (httpx.HTTPError, OSError, ValueError) as exc:
        logger.warning("Host agent desired network read failed: %s", exc)
        return None


async def host_agent_request(
    method: str,
    path: str,
    json: dict | None = None,
    *,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Generic host-agent call for preferences / SSH and similar."""
    return await _agent_request(method, path, json, timeout=timeout)


async def host_agent_upload(
    path: str,
    chunks: AsyncIterator[bytes],
    *,
    length: int,
    timeout: httpx.Timeout,
) -> dict[str, Any]:
    """Stream a large body (update file) to the host agent with an exact Content-Length."""
    headers = {**_agent_headers(), "Content-Length": str(length), "Content-Type": "application/x-tar"}
    async with httpx.AsyncClient(
        transport=_uds_transport(),
        base_url=_AGENT_BASE,
        timeout=timeout,
    ) as client:
        resp = await client.post(path, content=chunks, headers=headers)
        resp.raise_for_status()
        return resp.json()


async def probe_host_agent_health(*, timeout: float = 3.0) -> tuple[str, float, str]:
    """UDS GET ``/health``. Returns ``(healthy|unhealthy, latency_ms, detail)``. Never raises."""
    if not config.SWG_HOST_AGENT_PRESENT:
        return "not_configured", 0.0, "network is managed by Setup on the appliance console"
    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            transport=_uds_transport(),
            base_url=_AGENT_BASE,
            timeout=httpx.Timeout(timeout, connect=min(2.0, timeout)),
            headers=_agent_headers(),
        ) as client:
            resp = await client.get("/health")
            ms = (time.perf_counter() - t0) * 1000.0
            if resp.status_code < 400:
                return "healthy", ms, "uds"
            return "unhealthy", ms, f"http_{resp.status_code}"
    except (httpx.HTTPError, OSError, ValueError) as exc:
        ms = (time.perf_counter() - t0) * 1000.0
        logger.warning("Host agent health probe failed (%s): %s", config.SWG_HOST_AGENT_SOCKET, exc)
        return "unhealthy", ms, type(exc).__name__
    except Exception:
        ms = (time.perf_counter() - t0) * 1000.0
        logger.warning("Host agent health probe failed unexpectedly", exc_info=True)
        return "unhealthy", ms, "probe_error"
