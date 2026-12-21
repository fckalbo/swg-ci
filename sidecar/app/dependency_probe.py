"""W6F-LABA-ALERTS (LABA-02): does the sidecar reach MongoDB and, with single sign-on on, Keycloak?

Lab A stopped MongoDB for 4 minutes (S42) and Keycloak for 3 (S43): nothing alerted. No layout ships
a MongoDB exporter (and no exporter image is in the appliance image set), Keycloak is not scraped,
and the Health page's per-component gauge is written only when someone opens Health. This loop runs
in every sidecar worker from the start, whoever is looking:

- ``amastan_dependency_up{dependency="mongodb"}``: 1 when a MongoDB ping answers within
  PROBE_TIMEOUT_SECONDS, else 0 (no client at all is 0: nothing proves it answers);
- ``amastan_dependency_up{dependency="keycloak"}``: the Health row's verdict (healthy 1, unhealthy 0),
  written only when single sign-on is on and the identity service is past its start window;
- ``amastan_sso_enabled``: the single sign-on switch, so KeycloakDown follows it.

Rules: MongoDBDown / KeycloakDown in monitoring/prometheus/alert-rules-w6f-outage.yml.
"""

from __future__ import annotations

import asyncio
import logging
import os

import httpx
from prometheus_client import Gauge

from . import config, database

logger = logging.getLogger(__name__)

PROBE_SECONDS = 15.0
PROBE_TIMEOUT_SECONDS = 3.0

# mostrecent: a last-probe result (like swg_ai_available); the newest worker's answer wins.
amastan_dependency_up = Gauge(
    "amastan_dependency_up",
    "1 when this sidecar reaches the dependency at its last probe, 0 when it does not",
    ["dependency"],
    multiprocess_mode="mostrecent",
)
# livemax: a static switch, the same on every live worker (as amastan_ai_module_enabled).
amastan_sso_enabled = Gauge(
    "amastan_sso_enabled",
    "1 when single sign-on (Keycloak) is switched on for this appliance",
    multiprocess_mode="livemax",
)


def _refresh_sso_gauge() -> bool:
    on = bool(config.SWG_SSO_ENABLED)
    amastan_sso_enabled.set(1 if on else 0)
    return on


_refresh_sso_gauge()


async def _mongodb_up() -> int:
    client = getattr(database, "mongo_client", None)
    if client is None:
        return 0
    try:
        await asyncio.wait_for(client.admin.command("ping"), timeout=PROBE_TIMEOUT_SECONDS)
        return 1
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001 — any failure to answer is "not answering"
        return 0


async def _keycloak_up(http: httpx.AsyncClient) -> int | None:
    """Health row verdict: 1 healthy, 0 unhealthy, None while starting (no verdict either way)."""
    from .metrics_api import _keycloak_health_row

    url = os.getenv("DASHBOARD_KEYCLOAK_HEALTH", "http://keycloak:8080/realms/master")
    row = await _keycloak_health_row(http, url)
    status = row.get("status")
    if status == "healthy":
        return 1
    if status == "unhealthy":
        return 0
    return None


async def probe_once() -> dict[str, int | None]:
    out: dict[str, int | None] = {"mongodb": await _mongodb_up(), "keycloak": None}
    amastan_dependency_up.labels(dependency="mongodb").set(out["mongodb"])
    if _refresh_sso_gauge():
        async with httpx.AsyncClient(timeout=PROBE_TIMEOUT_SECONDS) as http:
            out["keycloak"] = await _keycloak_up(http)
        if out["keycloak"] is not None:
            amastan_dependency_up.labels(dependency="keycloak").set(out["keycloak"])
    return out


async def dependency_probe_loop() -> None:
    while True:
        try:
            await probe_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("dependency probe failed", exc_info=True)
        await asyncio.sleep(PROBE_SECONDS)
