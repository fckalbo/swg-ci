"""W9-6: the "Use my monitoring" switch, sidecar side (docs/design/w9-6-use-my-monitoring.md §5).

* ``GET /admin/monitoring/own``: the state, what the switch stops on this layout, what stays on.
* ``PUT /admin/monitoring/own`` ``{"on": bool}``: ``guarded_admin_change`` (trail down: 503, no
  effect) -> host agent ``PUT /v1/monitoring/own`` (fails: 503, nothing saved; refuses because the
  operator's module list names ``obs_full``, ruling Q3: 409, nothing saved) -> Mongo. A Mongo write
  that fails after the agent applied sends the previous state back and answers 503.

The switch stops the ``obs_full`` module's services (Grafana, Loki, Promtail, Tempo, otel-collector,
cAdvisor and the one-shot loki-init). Prometheus, Alertmanager and Health are never in it (founder
D9). Where the layout does not run the set (Community, standard), the switch is recorded and says
"Nothing to switch off on this edition" instead of pretending to stop anything.

Health reads ``health_state()``: the audited Mongo document when present, else the value the last
deploy rendered into the sidecar (``SWG_OWN_MONITORING``), else off.

Ruling W9-6 P3-FOLD: "on" is only reported as done once the services are gone. ``still_running()``
probes Grafana and Loki at the URLs Health probes; while one still answers (a deploy prune or a
switch change that could not stop it), the view says ``applied: false`` with its name, and Health
shows it red ("not applied"), never "off by your choice".
"""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StrictBool

from . import admin_audit_chain, config, database
from .api_tokens import require_interactive_session
from .auth import Identity
from .host_agent_client import host_agent_request
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter()

MODULE = "obs_full"
# Same list as config/modules/registry.yaml obs_full.services (sidecar/tests/test_w9_6_switch.py).
STOPS = ("cadvisor", "grafana_ha", "loki", "loki-init", "otel-collector", "promtail", "tempo")
NEVER = ("prometheus_ha", "alertmanager")
KEEPS = ["prometheus", "alertmanager", "health"]
SEED_ENV = "SWG_OWN_MONITORING"
AGENT_PATH = "/v1/monitoring/own"
# Stopping or starting the set (docker stop / up -d of seven containers).
AGENT_TIMEOUT_S = 120.0
HEALTH_READ_TIMEOUT_S = 1.0
_COLLECTION = "own_monitoring"
_SWITCH_ID = "switch"

NOTE_STAYS = "Prometheus and alerts stay on."
NOTE_NOTHING = (
    "Nothing to switch off on this edition: Grafana, Loki, Promtail, Tempo, otel-collector and cAdvisor "
    "do not run here. " + NOTE_STAYS
)
AGENT_FAILED = "The appliance agent could not apply this switch; nothing changed."
# Any HTTP answer means the container still runs; a removed container's name does not resolve.
PROBE_TIMEOUT_S = 2.0
# Ruling W9-6 Q3: the agent refuses (409) when the operator's module list names obs_full. These words
# are the sidecar's own (the agent's text is never echoed); the same in both agents (parity test).
CONFLICT = (
    "Use my monitoring (SWG_OWN_MONITORING) cannot be on while the operator's module list "
    "(--modules or /etc/amastan/modules.yaml) names obs_full. Remove obs_full from that list first, "
    "or leave Use my monitoring off. Nothing changed."
)


class OwnMonitoringBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    on: StrictBool


def _coll():
    coll = database.authenticated_collection(_COLLECTION)
    if coll is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    return coll


def _seed() -> bool | None:
    if SEED_ENV not in os.environ:
        return None
    return (os.environ.get(SEED_ENV) or "").strip().strip("'\"") == "1"


async def _read_switch(timeout: float | None = None) -> dict[str, Any] | None:
    coll = _coll()
    find = coll.find_one({"_id": _SWITCH_ID})
    doc = await (asyncio.wait_for(find, timeout) if timeout else find)
    return dict(doc) if doc else None


async def health_state() -> dict[str, Any]:
    """``{"on", "source"}`` for Health. Never raises: Health stays readable in a store outage."""
    try:
        doc = await _read_switch(HEALTH_READ_TIMEOUT_S)
        if doc is not None:
            return {"on": bool(doc.get("on")), "source": "switch"}
    except Exception as exc:  # noqa: BLE001 - Health falls back to the deploy seed, never errors
        logger.warning("own monitoring: switch unreadable for Health (%s)", type(exc).__name__)
    seed = _seed()
    if seed is None:
        return {"on": False, "source": "default"}
    return {"on": seed, "source": "seed"}


def edition_runs_set() -> bool:
    """Whether this layout runs the monitoring set without the switch (the deploy's module set)."""
    from .modules import module_enabled

    return bool(module_enabled(MODULE))


def probe_urls() -> dict[str, str]:
    """Grafana and Loki at the URLs Health probes (metrics_api.dashboard_system_health; parity test)."""
    loki = (config.LOKI_URL or "http://loki:3100").rstrip("/")
    if not loki.startswith("http"):
        loki = f"http://{loki}"
    grafana = os.getenv("DASHBOARD_GRAFANA_HEALTH", "http://grafana_ha:3000/api/health")
    return {"grafana_ha": grafana, "loki": f"{loki}/ready"}


async def answers(client: httpx.AsyncClient, url: str) -> bool:
    """True when anything answers at ``url`` (any HTTP status): the service still runs."""
    try:
        await client.get(url, timeout=PROBE_TIMEOUT_S)
    except httpx.RequestError:
        return False
    return True


async def still_running() -> list[str]:
    """The services the switch stops that still answer. Never raises."""
    out: list[str] = []
    try:
        async with httpx.AsyncClient() as client:
            for name, url in probe_urls().items():
                if await answers(client, url):
                    out.append(name)
    except Exception as exc:  # noqa: BLE001 - a probe error is reported as not verified, not as applied
        logger.warning("own monitoring: could not check the stopped services (%s)", type(exc).__name__)
        return list(probe_urls())
    return out


async def _applied(view: dict[str, Any]) -> dict[str, Any]:
    """``applied``: None while off or where the edition does not run the set; else whether all are gone."""
    if not (view["on"] and view["edition_runs_set"]):
        return {"applied": None, "still_running": []}
    running = await still_running()
    if running:
        logger.warning("own monitoring: on, but still running: %s", ", ".join(running))
    return {"applied": not running, "still_running": running}


def _view(doc: dict[str, Any] | None) -> dict[str, Any]:
    runs = edition_runs_set()
    if doc is not None:
        on, source = bool(doc.get("on")), "switch"
    else:
        seed = _seed()
        on, source = (bool(seed), "seed") if seed is not None else (False, "default")
    updated_at = (doc or {}).get("updated_at")
    if isinstance(updated_at, datetime):
        updated_at = updated_at.isoformat()
    return {
        "on": on,
        "source": source,
        "updated_by": (doc or {}).get("updated_by"),
        "updated_at": updated_at,
        "stops": list(STOPS) if runs else [],
        "keeps": list(KEEPS),
        "edition_runs_set": runs,
        "nothing_to_stop": not runs,
        "note": NOTE_STAYS if runs else NOTE_NOTHING,
    }


async def _put_agent(on: bool) -> dict[str, Any]:
    try:
        reply = await host_agent_request("PUT", AGENT_PATH, json={"own_monitoring": on}, timeout=AGENT_TIMEOUT_S)
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code if exc.response is not None else 0
        if code == 409:
            logger.info("own monitoring: refused, the operator's module list names obs_full")
            raise HTTPException(status_code=409, detail=CONFLICT) from exc
        logger.warning("own monitoring: host agent answered %s", code)
        raise HTTPException(status_code=503, detail=AGENT_FAILED) from exc
    except Exception as exc:  # noqa: BLE001 - socket missing, timeout: nothing changed
        logger.warning("own monitoring: host agent unreachable (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail=AGENT_FAILED) from exc
    if not isinstance(reply, dict):
        raise HTTPException(status_code=503, detail=AGENT_FAILED)
    named = [str(s) for s in (reply.get("stopped") or []) + (reply.get("started") or [])]
    if set(named) & set(NEVER):
        logger.error("own monitoring: the host agent reported a never-switchable service")
        raise HTTPException(status_code=503, detail=AGENT_FAILED)
    return reply


def _gate(principal: Identity) -> None:
    require_interactive_session(principal)


@router.get("/admin/monitoring/own")
async def get_own_monitoring(principal: Identity = Depends(require_role("superadmin"))) -> dict[str, Any]:
    _gate(principal)
    out = _view(await _read_switch())
    out.update(await _applied(out))
    return out


@router.put("/admin/monitoring/own")
async def put_own_monitoring(
    body: OwnMonitoringBody,
    request: Request,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    _gate(principal)
    coll = _coll()
    before = await _read_switch()
    previous = bool((before or {}).get("on")) if before is not None else bool(_seed())
    runs = edition_runs_set()
    stops = list(STOPS) if runs else []
    now = datetime.now(timezone.utc)

    async def perform() -> dict[str, Any]:
        reply = await _put_agent(body.on)
        try:
            await coll.update_one(
                {"_id": _SWITCH_ID},
                {"$set": {"on": body.on, "updated_by": principal.user_id, "updated_at": now}},
                upsert=True,
            )
        except Exception as exc:
            logger.warning("own monitoring: switch not saved (%s); restoring the previous state", type(exc).__name__)
            try:
                await _put_agent(previous)
            except HTTPException:
                logger.error("own monitoring: could not restore the host agent's previous state")
            raise HTTPException(status_code=503, detail="The switch was not saved; the previous state was restored.") from exc
        return reply

    reply = await admin_audit_chain.guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="monitoring.own_switch",
        started_details={"on": body.on, "stops": stops, "edition_runs_set": runs},
        perform=perform,
        completed_details=lambda r: {"stopped": list(r.get("stopped") or []), "started": list(r.get("started") or [])},
    )
    out = _view({"on": body.on, "updated_by": principal.user_id, "updated_at": now})
    out["stopped"] = [str(s) for s in reply.get("stopped") or []]
    out["started"] = [str(s) for s in reply.get("started") or []]
    out.update(await _applied(out))
    return out
