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

Ruling W9-6 P3-FOLD: "on" is only reported as done once the services are gone. ``probe_now()``
probes Grafana and Loki at the URLs Health probes; while one still answers (a deploy prune or a
switch change that could not stop it), the view says ``applied: false`` with its name, and Health
shows it red ("not applied"), never "off by your choice". CTO RULING W9-6 Q-APPLIED (round 3): the
route uses the strict rule; gone only on a confirmed absence (refused, NXDOMAIN), a timeout or any
other error is ``applied: false`` with the name in ``not_answering``. Health keeps its phase-1 rule.
"""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import time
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
from .redis_call import circuit_breaker as _redis_breaker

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
# W9-6 F2: the Logs API and the notification links, once the switch is applied (never "down").
OFF_LOG_STORE = (
    "The log store (Loki) is off by your choice: you use your own monitoring. Service status and alerts on "
    "the appliance keep working."
)
OFF_GRAFANA = (
    "Grafana is off by your choice: you use your own monitoring, so the Grafana and Prometheus "
    "(Grafana Explore) links are not shown. Prometheus and alerts stay on."
)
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


async def health_state(timeout: float = HEALTH_READ_TIMEOUT_S) -> dict[str, Any]:
    """``{"on", "source"}`` for Health. Never raises: Health stays readable in a store outage."""
    try:
        doc = await _read_switch(timeout)
        if doc is not None:
            return {"on": bool(doc.get("on")), "source": "switch"}
    except Exception as exc:  # noqa: BLE001 - Health falls back to the deploy seed, never errors
        logger.warning("own monitoring: switch unreadable for Service status (%s)", type(exc).__name__)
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
    """The services the switch stops that answered (strict probe, ``probe_now``), in ``probe_urls()``
    order. Never raises."""
    return (await probe_now())["still_running"]


# --- F1/F2 views (CTO RULING W9-6 PROBE HONESTY) -----------------------------------------------------
# Health keeps its phase-1 rule (``answers``; metrics_api._own_monitoring_row). The console views
# (effective snapshot, Logs API, notification links) use this stricter one.
RUNNING, ABSENT, NOT_ANSWERING = "running", "absent", "not_answering"
# Probe results are cached and refreshed off the request path: /admin/edition never waits on a probe.
PROBE_CACHE_TTL_S = 30.0
# No refresh within about twice the TTL: stale, never "off by choice" (shown as not verified).
PROBE_STALE_AFTER_S = 2 * PROBE_CACHE_TTL_S
_probe_cache: dict[str, Any] = {"at": None, "states": {}}
_probe_refresh: asyncio.Task | None = None


def view_switch_budget_s() -> float:
    """The switch read on the view paths: the sidecar's normal Redis budget
    (``CircuitBreaker.REDIS_TIMEOUT_SECONDS``, ``sidecar/circuit_breaker.py``), not Health's 1 s."""
    return float(_redis_breaker.REDIS_TIMEOUT_SECONDS)


def _leaf_errors(exc: BaseException) -> list[BaseException]:
    """The innermost causes of ``exc`` (httpx -> httpcore -> OSError / ExceptionGroup -> socket error).

    httpcore keeps the OSError in ``args[0]`` and a suppressed ``__context__`` (no ``__cause__``), so
    every link is followed. An unrelated leaf only makes the absence unconfirmed (the fail-safe side)."""
    out: list[BaseException] = []
    seen: set[int] = set()
    stack = [exc]
    while stack:
        err = stack.pop()
        if id(err) in seen:
            continue
        seen.add(id(err))
        nxt: list[BaseException] = list(getattr(err, "exceptions", None) or [])
        nxt += [a for a in err.args if isinstance(a, BaseException)]
        nxt += [e for e in (err.__cause__, err.__context__) if e is not None]
        if nxt:
            stack.extend(e for e in nxt if id(e) not in seen)
        else:
            out.append(err)
    return out


def _confirmed_absence(err: BaseException) -> bool:
    """Connection refused, or the compose name does not resolve (NXDOMAIN: ``EAI_NONAME``). A DNS server
    failure or timeout (``EAI_AGAIN``), TLS or anything else is not a confirmed absence."""
    if isinstance(err, socket.gaierror):
        return err.errno == socket.EAI_NONAME
    return isinstance(err, ConnectionRefusedError)


async def probe_state(client: httpx.AsyncClient, url: str) -> str:
    """``running`` (any HTTP answer), ``absent`` (confirmed) or ``not_answering`` (everything else)."""
    try:
        await client.get(url, timeout=PROBE_TIMEOUT_S)
    except httpx.ConnectError as exc:
        leaves = _leaf_errors(exc)
        return ABSENT if leaves and all(_confirmed_absence(e) for e in leaves) else NOT_ANSWERING
    except Exception as exc:  # noqa: BLE001 - a timeout or any other error is "not answering", never absent
        logger.info("own monitoring: %s not answering (%s)", url, type(exc).__name__)
        return NOT_ANSWERING
    return RUNNING


def view_state(switch_on: bool, probe: str | None) -> str:
    """The console view of one service. ``None``: no fresh probe result (stale or never filled)."""
    if probe == RUNNING:
        return "running"  # never hidden, switch on or off
    if probe is None:
        return "not_verified"
    if probe == ABSENT:
        # NXDOMAIN also means a crashed or exited container: only the switch makes it "by choice".
        return "off_by_choice" if switch_on else "down"
    return "not_answering"


async def _probe_states() -> dict[str, str]:
    """One ``probe_state`` per service, at the same time, in ``probe_urls()`` order. Raises only when
    the client cannot be built."""
    probes = probe_urls()
    async with httpx.AsyncClient() as client:
        found = await asyncio.gather(*(probe_state(client, url) for url in probes.values()), return_exceptions=True)
    return {n: (r if isinstance(r, str) else NOT_ANSWERING) for n, r in zip(probes, found)}


async def _refresh_probes() -> None:
    try:
        states = await _probe_states()
    except Exception as exc:  # noqa: BLE001 - the cache ages out to stale, never to "off by choice"
        logger.warning("own monitoring: probe refresh failed (%s)", type(exc).__name__)
        return
    _probe_cache["states"] = states
    _probe_cache["at"] = time.monotonic()


async def probe_now() -> dict[str, list[str]]:
    """GET/PUT /admin/monitoring/own (CTO RULING W9-6 Q-APPLIED): a fresh probe, never the view cache.
    ``still_running``: answered. ``not_answering``: neither answered nor confirmed gone (timeout, DNS
    server failure, any other error), the same meaning as ``obs_full.not_answering``. Never raises."""
    try:
        states = await _probe_states()
    except Exception as exc:  # noqa: BLE001 - no probe is not "gone": every service is not answering
        logger.warning("own monitoring: could not check the stopped services (%s)", type(exc).__name__)
        states = dict.fromkeys(probe_urls(), NOT_ANSWERING)
    return {
        "still_running": [n for n, st in states.items() if st == RUNNING],
        "not_answering": [n for n, st in states.items() if st not in (RUNNING, ABSENT)],
    }


def _kick_probe_refresh() -> None:
    """Start a background refresh unless one runs already (one at a time per worker)."""
    global _probe_refresh
    if _probe_refresh is not None and not _probe_refresh.done():
        return
    _probe_refresh = asyncio.get_running_loop().create_task(_refresh_probes(), name="own-monitoring-probes")


def _reset_probe_cache() -> None:
    """Tests only."""
    global _probe_refresh
    _probe_cache.update(at=None, states={})
    _probe_refresh = None


def cached_probes() -> dict[str, Any]:
    """The cached probe states, never waiting: older than the TTL starts a refresh; stale returns none."""
    at = _probe_cache["at"]
    age = None if at is None else max(0.0, time.monotonic() - at)
    if age is None or age >= PROBE_CACHE_TTL_S:
        _kick_probe_refresh()
    stale = age is None or age > PROBE_STALE_AFTER_S
    return {
        "states": {} if stale else dict(_probe_cache["states"]),
        "probe_age_s": None if age is None else round(age, 1),
        "stale": stale,
        "ttl_s": PROBE_CACHE_TTL_S,
    }


async def switch_on_here() -> bool:
    """The switch is on (read within the Redis budget, then the seed) and this edition runs the set.
    Never raises."""
    try:
        return edition_runs_set() and bool((await health_state(view_switch_budget_s())).get("on"))
    except Exception as exc:  # noqa: BLE001 - unresolved is not "off by choice": show what runs
        logger.warning("own monitoring: switch state not resolved (%s)", type(exc).__name__)
        return False


async def monitoring_view() -> dict[str, Any] | None:
    """F1/F2: None while the switch is off here (no probe; the existing paths, Health shows "down").
    Else ``{"views": {name: view_state}, "probe_age_s", "stale", "ttl_s"}`` from the cache."""
    if not await switch_on_here():
        return None
    snap = cached_probes()
    views = {name: view_state(True, snap["states"].get(name)) for name in probe_urls()}
    return {"views": views, "probe_age_s": snap["probe_age_s"], "stale": snap["stale"], "ttl_s": snap["ttl_s"]}


async def off_by_choice(name: str) -> bool:
    """W9-6 F2: ``name`` (``grafana_ha`` or ``loki``) is off by the switch: switch on, confirmed absent,
    fresh probe. Never raises; anything else is False, so a running service is never hidden."""
    view = await monitoring_view()
    return bool(view) and view["views"].get(name) == "off_by_choice"


async def _applied(view: dict[str, Any]) -> dict[str, Any]:
    """``applied``: None while off or where the edition does not run the set; else whether all are
    confirmed gone (``probe_now``: a fresh probe, so a PUT's answer is never a stale cache)."""
    if not (view["on"] and view["edition_runs_set"]):
        return {"applied": None, "still_running": [], "not_answering": []}
    found = await probe_now()
    running, silent = found["still_running"], found["not_answering"]
    if running or silent:
        logger.warning(
            "own monitoring: on, but still running: %s; not answering: %s",
            ", ".join(running) or "-", ", ".join(silent) or "-",
        )
    return {"applied": not running and not silent, "still_running": running, "not_answering": silent}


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
