"""W9-2: the push (remote_write) control plane, sidecar side (design §4.6).

* ``GET|PUT /admin/metrics-export/push``: the switch, and the destinations without any secret.
* ``POST /admin/metrics-export/destinations``: add one destination (``name``, ``url``, ``profile``,
  ``ca_pem``, ``token``).
* ``DELETE /admin/metrics-export/destinations/{name}``: remove one.

Order of every change: validate (400/422, no trail row, no agent call) -> ``guarded_admin_change``
(trail down: 503, no effect) -> host-agent ``PUT /v1/metrics/remote-write`` with the full desired
state (fails: 503, nothing saved) -> Mongo. The token and the CA travel once, in the PUT that adds the
destination; Mongo, the trail and the logs keep only a 12-hex SHA-256 prefix of each.

Delivery (§4.5, R5 item 6) comes from the sending Prometheus: ``GET /metrics`` of the ``metrics-push``
container on the compose network (``prometheus_remote_storage_*`` per ``remote_name``). Prometheus
exports no error text, so a failing row says "failing since" the last sample it sent and names the
container log; it never invents a message.

Data custody (R5 item 7): the sidecar runs in a container and cannot see the host's interfaces. It
refuses ``SWG_DATA_IP`` itself and the data subnet the agents last reported (``data_cidrs`` in their
reply, kept on the switch document); the agents check the interface prefix on every PUT, and their
refusal reason (field only, never a value) is shown as is.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Literal

import httpx
from cryptography import x509
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import admin_audit_chain, config, database
from .api_tokens import require_interactive_session
from .auth import Identity
from .host_agent_client import host_agent_request
from .metrics_custody import refused_url_reason, valid_name
from .metrics_profiles import PROFILES
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter()

AGENT_PATH = "/v1/metrics/remote-write"
AGENT_TIMEOUT_S = 30.0
STATUS_URL = os.getenv("SWG_METRICS_PUSH_STATUS_URL", "http://metrics-push:9090/metrics")
STATUS_TIMEOUT_S = 3.0
# Four scrape intervals (30 s) without a newer sample sent: the destination is failing.
STALE_AFTER_S = 120.0
LOG_HINT = "docker logs of the metrics-push container"
_SERIES = re.compile(r"^(prometheus_remote_storage_[a-z_]+)\{([^}]*)\}\s+(\S+)")
_REMOTE_NAME = re.compile(r'remote_name="([^"]*)"')
# An agent refusal is one of the agents' own fixed messages (field and reason, never a value).
_SAFE_DETAIL = re.compile(r"^[a-z_]+(?: [a-z_]+){0,3}: [A-Za-z0-9 ,.'()/-]{1,120}$")
_COLLECTION = "metrics_push"
_SWITCH_ID = "switch"
_KIND = "destination"


class PushSwitchBody(BaseModel):
    enabled: bool


class DestinationBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=63)
    url: str = Field(..., min_length=8, max_length=2048)
    profile: Literal["operations", "blocks_incidents"] = "operations"
    ca_pem: str = Field(..., min_length=1, max_length=65536)
    token: str = Field(..., min_length=1, max_length=4096)


def _coll():
    coll = database.authenticated_collection(_COLLECTION)
    if coll is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    return coll


def _sha12(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _valid_cidrs(raw) -> list[str]:
    out = []
    for c in raw if isinstance(raw, list) else []:
        try:
            out.append(str(ipaddress.ip_network(str(c), strict=False)))
        except ValueError:
            continue
    return out


def _data_cidrs(reported=()) -> list[str]:
    """``SWG_DATA_IP`` plus the data subnet the agents last reported."""
    ip = (getattr(config, "SWG_DATA_IP", "") or "").strip()
    return ([ip] if ip else []) + _valid_cidrs(list(reported or []))


def _valid_ca(pem: str) -> bool:
    try:
        return bool(x509.load_pem_x509_certificates(pem.encode("utf-8")))
    except ValueError:
        return False


def _check(body: DestinationBody, reported=()) -> None:
    """Every refusal before any effect. Messages name the field, never the value."""
    if not valid_name(body.name):
        raise HTTPException(status_code=400, detail="name: lower-case letters, digits and '-' only (max 63)")
    reason = refused_url_reason(body.url, data_cidrs=_data_cidrs(reported))
    if reason:
        raise HTTPException(status_code=400, detail=f"url refused: {reason}")
    if body.profile not in PROFILES:
        raise HTTPException(status_code=400, detail="profile: operations or blocks_incidents")
    if not body.token.strip():
        raise HTTPException(status_code=400, detail="token: required")
    if not _valid_ca(body.ca_pem):
        raise HTTPException(status_code=400, detail="ca_pem: not a PEM certificate")


async def _switch() -> dict[str, Any]:
    return await _coll().find_one({"_id": _SWITCH_ID}) or {}


async def _state() -> tuple[bool, list[dict[str, Any]]]:
    coll = _coll()
    switch = await coll.find_one({"_id": _SWITCH_ID})
    dests = [d async for d in coll.find({"kind": _KIND}).sort("created_at", 1)]
    return bool((switch or {}).get("enabled")), dests


async def _keep_reported_cidrs(coll, reply: dict[str, Any]) -> None:
    cidrs = _valid_cidrs(reply.get("data_cidrs"))
    if cidrs:
        await coll.update_one({"_id": _SWITCH_ID}, {"$set": {"data_cidrs": cidrs}}, upsert=True)


async def _read_push_metrics() -> str:
    async with httpx.AsyncClient(timeout=STATUS_TIMEOUT_S) as client:
        r = await client.get(STATUS_URL)
        r.raise_for_status()
        return r.text


def _parse_remote_storage(text: str) -> dict[str, dict[str, float]]:
    """{remote_name: {metric: value}} from the exposition text (sums over the url label)."""
    out: dict[str, dict[str, float]] = {}
    for line in text.splitlines():
        m = _SERIES.match(line)
        if not m:
            continue
        rn = _REMOTE_NAME.search(m.group(2))
        if not rn:
            continue
        try:
            value = float(m.group(3))
        except ValueError:
            continue
        row = out.setdefault(rn.group(1), {})
        row[m.group(1)] = row.get(m.group(1), 0.0) + value
    return out


def _delivery(name: str, series: dict[str, dict[str, float]] | None, now: float) -> dict[str, Any]:
    if series is None:
        return {"state": "unknown", "last_sent_at": None, "samples_failed": None, "samples_dropped": None,
                "failing_since": None, "log": LOG_HINT}  # fmt: skip
    row = series.get(name, {})
    sent = row.get("prometheus_remote_storage_queue_highest_sent_timestamp_seconds") or None
    failed = row.get("prometheus_remote_storage_samples_failed_total")
    dropped = row.get("prometheus_remote_storage_samples_dropped_total")
    failing = sent is None or now - sent > STALE_AFTER_S
    return {
        "state": "failing" if failing else "ok",
        "last_sent_at": sent,
        "samples_failed": None if failed is None else int(failed),
        "samples_dropped": None if dropped is None else int(dropped),
        # "failing since" the newest sample that left; None while it never sent one.
        "failing_since": sent if failing else None,
        "log": LOG_HINT,
    }


async def push_status() -> dict[str, Any]:
    """The push half of the status list (also in ``GET /admin/metrics-export/destinations``)."""
    enabled, dests = await _state()
    running = enabled and bool(dests)
    series: dict[str, dict[str, float]] | None = None
    if running:
        try:
            series = _parse_remote_storage(await _read_push_metrics())
        except Exception as exc:  # noqa: BLE001 - status only: shown as "unknown", never an error page
            logger.warning("metrics push: status unreadable (%s)", type(exc).__name__)
    now = time.time()
    rows = []
    for d in dests:
        row = _public(d)
        row["delivery"] = _delivery(d["name"], series, now) if running else {"state": "stopped", "log": LOG_HINT}
        rows.append(row)
    return {"enabled": enabled, "state": "running" if running else "stopped", "destinations": rows}


def _public(d: dict[str, Any]) -> dict[str, Any]:
    return {k: d.get(k) for k in ("name", "url", "profile", "ca_sha256", "token_sha256", "created_by", "created_at")}


def _desired(enabled: bool, dests: list[dict[str, Any]], *, add: DestinationBody | None = None) -> dict[str, Any]:
    out = [{"name": d["name"], "url": d["url"], "profile": d["profile"]} for d in dests]
    if add is not None:
        out.append(
            {"name": add.name, "url": add.url, "profile": add.profile, "ca_pem": add.ca_pem, "token": add.token}
        )
    return {"enabled": enabled, "destinations": out}


async def _put_agent(desired: dict[str, Any]) -> dict[str, Any]:
    """The agent PUT. Never logs the body; a refusal maps to 400, anything else to 503."""
    try:
        return await host_agent_request("PUT", AGENT_PATH, json=desired, timeout=AGENT_TIMEOUT_S)
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code if exc.response is not None else 0
        logger.warning("metrics push: host agent answered %s", code)
        if code == 400:
            detail = "the host agent refused the destination"
            try:
                said = exc.response.json().get("detail")
            except Exception:  # noqa: BLE001 - not JSON: keep the generic message
                said = None
            if isinstance(said, str) and _SAFE_DETAIL.fullmatch(said):
                detail = said
            raise HTTPException(status_code=400, detail=detail) from exc
        raise HTTPException(status_code=503, detail="host agent metrics push unavailable") from exc
    except Exception as exc:
        logger.warning("metrics push: host agent unreachable (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="host agent metrics push unavailable") from exc


async def _put_agent_back(desired: dict[str, Any]) -> None:
    try:
        await _put_agent(desired)
    except HTTPException:
        logger.error("metrics push: could not restore the host agent's previous state")


def _gate(principal: Identity) -> None:
    require_interactive_session(principal)


@router.get("/admin/metrics-export/push")
async def get_push(principal: Identity = Depends(require_role("superadmin"))) -> dict[str, Any]:
    _gate(principal)
    return await push_status()


@router.put("/admin/metrics-export/push")
async def put_push(
    body: PushSwitchBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    _gate(principal)
    coll = _coll()
    _, dests = await _state()

    async def perform() -> dict[str, Any]:
        reply = await _put_agent(_desired(body.enabled, dests))
        await _keep_reported_cidrs(coll, reply)
        await coll.update_one(
            {"_id": _SWITCH_ID},
            {"$set": {"enabled": body.enabled, "updated_by": principal.user_id, "updated_at": datetime.now(timezone.utc)}},
            upsert=True,
        )
        return reply

    reply = await admin_audit_chain.guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="metrics_push.switch",
        started_details={"enabled": body.enabled, "destinations": [d["name"] for d in dests]},
        perform=perform,
    )
    return {"enabled": body.enabled, "state": str(reply.get("state") or "stopped")}


@router.post("/admin/metrics-export/destinations")
async def add_destination(
    body: DestinationBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    _gate(principal)
    _check(body, (await _switch()).get("data_cidrs"))
    coll = _coll()
    enabled, dests = await _state()
    if any(d.get("name") == body.name for d in dests):
        raise HTTPException(status_code=409, detail="a destination with this name exists; remove it first")
    doc = {
        "kind": _KIND,
        "name": body.name,
        "url": body.url,
        "profile": body.profile,
        "ca_sha256": _sha12(body.ca_pem),
        "token_sha256": _sha12(body.token),
        "created_by": principal.user_id,
        "created_at": datetime.now(timezone.utc),
    }

    async def perform() -> dict[str, Any]:
        reply = await _put_agent(_desired(enabled, dests, add=body))
        try:
            await _keep_reported_cidrs(coll, reply)
            await coll.insert_one(dict(doc))
        except Exception as exc:
            await _put_agent_back(_desired(enabled, dests))
            raise HTTPException(status_code=503, detail="destination not saved") from exc
        return reply

    reply = await admin_audit_chain.guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="metrics_push.destination_add",
        started_details={k: doc[k] for k in ("name", "url", "profile", "ca_sha256", "token_sha256")},
        perform=perform,
    )
    logger.info("metrics push: destination %s added", body.name)
    return {"destination": _public(doc), "state": str(reply.get("state") or "stopped")}


@router.delete("/admin/metrics-export/destinations/{name}")
async def remove_destination(
    name: str,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    _gate(principal)
    coll = _coll()
    enabled, dests = await _state()
    if not any(d.get("name") == name for d in dests):
        raise HTTPException(status_code=404, detail="no such destination")
    rest = [d for d in dests if d.get("name") != name]

    async def perform() -> dict[str, Any]:
        reply = await _put_agent(_desired(enabled, rest))
        try:
            await coll.delete_one({"kind": _KIND, "name": name})
        except Exception as exc:
            logger.error("metrics push: %s removed on the host but not in the database", name)
            raise HTTPException(status_code=503, detail="destination removal not saved") from exc
        return reply

    reply = await admin_audit_chain.guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="metrics_push.destination_remove",
        started_details={"name": name},
        perform=perform,
    )
    return {"removed": name, "state": str(reply.get("state") or "stopped")}
