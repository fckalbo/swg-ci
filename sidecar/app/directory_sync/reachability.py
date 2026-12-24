"""Background reachability check of the company directory (W6F-LABA-SIGNIN, LABA-11).

Lab A S48: with the domain controller blackholed, nothing noticed until someone pressed Test
connection, browsed OUs or ran a sync, and the "Directory (AD / LDAP) unreachable" item that
raised is an identity item, which never reaches chat (``notifications/dispatch.py``
``CHAT_CATEGORIES``). Health stayed "all healthy" while every AD user's company sign-in failed.

Every ``CHECK_SECONDS`` on the background leader (``directory_sync/loop.py``):

- Targets: host and port of the LDAP provider's connection URL in Keycloak (the realm the console
  manages). Only ``connectionUrl`` is read; the bind password is never read, used or logged.
  The last targets are kept in Redis (host and port only) for when Keycloak itself is down.
- Check (W9-4, ruling LDAP SOURCE): Keycloak itself connects, from Keycloak's own path (the
  management egress), with ``POST /admin/realms/<realm>/testLDAPConnection``
  (``action=testConnection``, one call per address, no ``componentId``, no ``bindCredential``, so
  no bind and no stored password). The sidecar never connects to the directory itself: it is not
  on that path. Any one address answering is enough (a second domain controller carries sign-in).
  Keycloak not answering is ``unknown``. When no address answers, the host agent's management
  egress state names the cause: egress not ready, or the firewall sentence with the management
  address (also when the agent cannot tell).
- State in Redis ``STATE_KEY`` for the Health row (``metrics_api._directory_reachability_row``).
- Alert: ``system.directory_unreachable`` (System, so it reaches chat) once the directory has not
  answered for ``GRACE_SECONDS``; cleared at the first check that answers again.

A check that cannot tell (no target known) is ``unknown``: it never says "reachable".
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException

from .. import config, database, host_agent_client
from ..notifications.service import get_notification_service

logger = logging.getLogger(__name__)

EVENT_ID = "system.directory_unreachable"
STATE_KEY = "swg:directory:reachability"
TARGETS_KEY = "swg:directory:reachability_targets"
CHECK_SECONDS = 60
CONNECT_TIMEOUT_SECONDS = 5.0
GRACE_SECONDS = 180
# The Health row says "unknown" when the last check is older than this (leader gone, loop stuck).
STALE_AFTER_SECONDS = 300
_STATE_TTL_SECONDS = 3600
_KEYCLOAK_TIMEOUT_SECONDS = 10.0
_DEFAULT_PORTS = {"ldap": 389, "ldaps": 636}
_TLS_PORTS = frozenset({636, 3269})
EGRESS_STATE_PATH = "/v1/net/mgmt-egress"
_EGRESS_TIMEOUT_SECONDS = 3.0
_KEYCLOAK_DOWN = "identity service not answering; the directory cannot be checked"


class LdapTarget(tuple):
    """``(host, port)``, equal to the plain pair, keeping the URL scheme for Keycloak's test."""

    def __new__(cls, host: str, port: int, scheme: str | None = None):
        target = super().__new__(cls, (str(host), int(port)))
        target.scheme = scheme if scheme in _DEFAULT_PORTS else ("ldaps" if int(port) in _TLS_PORTS else "ldap")
        return target


def _ldap_url(target: tuple[str, int]) -> str:
    host, port = target[0], int(target[1])
    scheme = getattr(target, "scheme", None) or ("ldaps" if port in _TLS_PORTS else "ldap")
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}:{port}"


def _now() -> float:
    """Wall clock (tests replace it)."""
    return time.time()


def _iso(ts: float | None) -> str | None:
    if not ts:
        return None
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()


def parse_targets(connection_url: str) -> list[tuple[str, int]]:
    """``ldap[s]://host[:port]`` entries (Keycloak allows several, space separated)."""
    out: list[tuple[str, int]] = []
    for part in (connection_url or "").split():
        try:
            u = urlsplit(part.strip())
            scheme = (u.scheme or "").lower()
            if scheme not in _DEFAULT_PORTS or not u.hostname:
                continue
            port = u.port or _DEFAULT_PORTS[scheme]
        except ValueError:
            continue
        target = LdapTarget(u.hostname, int(port), scheme)
        if target not in out:
            out.append(target)
    return out


async def _keycloak_test(client: httpx.AsyncClient, token: str, target: tuple[str, int]) -> bool | None:
    """Keycloak's own connection test for one address: ``True`` answered, ``False`` not answered,
    ``None`` Keycloak itself did not give a usable answer."""
    realm = (config.KEYCLOAK_REALM or "ai-swg").strip() or "ai-swg"
    url = f"{config.KEYCLOAK_ADMIN_URL}/admin/realms/{realm}/testLDAPConnection"
    body = {
        "action": "testConnection",
        "connectionUrl": _ldap_url(target),
        "connectionTimeout": str(int(CONNECT_TIMEOUT_SECONDS * 1000)),
    }
    r = await client.post(url, json=body, headers={"Authorization": f"Bearer {token}"})
    if r.status_code in (200, 204):
        return True
    if r.status_code == 400:
        return False
    logger.warning("directory reachability: Keycloak LDAP test answered HTTP %s", r.status_code)
    return None


async def _egress_not_ready_reason() -> str | None:
    """The host agent's management-egress state: the reason when it is not ready, else ``None``
    (ready, or the agent cannot tell: the caller then gives the firewall sentence)."""
    try:
        state = await host_agent_client.host_agent_request("GET", EGRESS_STATE_PATH, timeout=_EGRESS_TIMEOUT_SECONDS)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        logger.info("directory reachability: egress state not readable (%s)", type(exc).__name__)
        return None
    if isinstance(state, dict) and state.get("ready") is False:
        return str(state.get("reason") or "no reason given")[:200]
    return None


def _firewall_sentence(targets: list[tuple[str, int]]) -> str:
    mgmt = config.SWG_MGMT_IP or "(not set)"
    shown = ", ".join(f"{h}:{p}" for h, p in targets)
    return f"directory not reachable from the management address {mgmt}: allow it in the firewall ({shown})"


async def probe_targets(targets: list[tuple[str, int]]) -> tuple[bool | None, str]:
    """``(True, "")`` when Keycloak reaches any address; ``(False, reason)`` when none answers;
    ``(None, reason)`` when Keycloak itself cannot be asked."""
    from .. import admin_keycloak_ldap as kl

    if not targets:
        return False, "no directory address to check"
    if not kl._kc_configured():
        return None, _KEYCLOAK_DOWN
    try:
        async with httpx.AsyncClient(timeout=_KEYCLOAK_TIMEOUT_SECONDS) as client:
            token = await kl._master_token(client)
            answers = await asyncio.gather(*[_keycloak_test(client, token, t) for t in targets])
    except (HTTPException, httpx.HTTPError, OSError, ValueError) as exc:
        logger.info("directory reachability: Keycloak not answering (%s)", type(exc).__name__)
        return None, _KEYCLOAK_DOWN
    if any(a is True for a in answers):
        return True, ""
    if any(a is None for a in answers):
        return None, _KEYCLOAK_DOWN
    reason = await _egress_not_ready_reason()
    if reason is not None:
        return False, f"directory sign-in is paused: the management egress is not ready ({reason})"
    return False, _firewall_sentence(targets)


async def _redis_get_json(key: str) -> Any:
    from ..redis_call import redis_call

    raw = await asyncio.wait_for(redis_call(database.redis_client.get, key), 2.0)
    if not raw:
        return None
    return json.loads(raw)


async def _redis_set_json(key: str, value: Any) -> None:
    from ..redis_call import redis_call

    await asyncio.wait_for(
        redis_call(database.redis_client.set, key, json.dumps(value, separators=(",", ":")), ex=_STATE_TTL_SECONDS * 24),
        2.0,
    )


async def load_targets() -> list[tuple[str, int]] | None:
    """Directory addresses from Keycloak; ``[]`` when none is connected; ``None`` when unknown."""
    from .. import admin_keycloak_ldap as kl

    if not config.SWG_SSO_ENABLED:
        return []
    fresh: list[tuple[str, int]] | None = None
    if kl._kc_configured():
        try:
            async with httpx.AsyncClient(timeout=_KEYCLOAK_TIMEOUT_SECONDS) as client:
                token = await kl._master_token(client)
                comp = kl._pick_ldap_component(await kl._list_user_storage_components(client, token))
            if comp is None:
                fresh = []
            else:
                fresh = parse_targets(kl._cfg_first(comp.get("config") or {}, "connectionUrl"))
        except Exception as exc:  # noqa: BLE001 — Keycloak down: fall back to the kept targets
            logger.info("directory reachability: Keycloak not readable (%s)", type(exc).__name__)
    if fresh is not None:
        try:
            kept_rows = [[t[0], t[1], getattr(t, "scheme", None)] for t in fresh]
            await _redis_set_json(TARGETS_KEY, {"targets": kept_rows, "saved_at": _now()})
        except Exception:  # noqa: BLE001
            logger.info("directory reachability: targets not kept (Redis)", exc_info=True)
        return fresh
    try:
        kept = await _redis_get_json(TARGETS_KEY)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(kept, dict) or not isinstance(kept.get("targets"), list):
        return None
    return [LdapTarget(str(row[0]), int(row[1]), row[2] if len(row) > 2 else None) for row in kept["targets"]]


async def read_state() -> dict[str, Any] | None:
    """Last check as stored, or ``None`` when it cannot be read (or never ran)."""
    if database.redis_client is None:
        return None
    try:
        state = await _redis_get_json(STATE_KEY)
    except Exception:  # noqa: BLE001
        return None
    return state if isinstance(state, dict) else None


async def _publish(active: bool, summary_detail: str) -> None:
    await get_notification_service().publish(EVENT_ID, active=active, detail=summary_detail)


async def check_once() -> dict[str, Any]:
    """One check: probe, store the state, open or clear the alert. Returns the stored state."""
    now = _now()
    try:
        prev = await read_state() or {}
    except Exception:  # noqa: BLE001
        prev = {}
    if not config.SWG_SSO_ENABLED:
        state: dict[str, Any] = {"state": "not_configured", "detail": "single sign-on is off"}
    else:
        targets = await load_targets()
        if targets is None:
            state = {"state": "unknown", "detail": "no directory address is known (identity service not answering)"}
        elif not targets:
            state = {"state": "not_configured", "detail": "no company directory is connected"}
        else:
            ok, detail = await probe_targets(targets)
            if ok is None:
                state = {"state": "unknown", "detail": detail, "targets": len(targets)}
            else:
                state = {"state": "reachable" if ok else "unreachable", "detail": detail, "targets": len(targets)}
    alerted = bool(prev.get("alerted"))
    since = prev.get("unreachable_since") if prev.get("state") in ("unreachable", "unknown") else None
    if state["state"] == "unreachable":
        since = float(since or now)
        state["unreachable_since"] = since
        state["unreachable_since_iso"] = _iso(since)
        if not alerted and now - since >= GRACE_SECONDS:
            n = int(state.get("targets") or 0)
            try:
                await _publish(True, f"no directory address answered for {int(now - since) // 60} min ({n} tried)")
                alerted = True
            except Exception:  # noqa: BLE001
                logger.warning("directory reachability alert not published", exc_info=True)
    elif state["state"] == "unknown":
        # Cannot tell: keep the outage clock and the alert as they are.
        if since:
            state["unreachable_since"] = since
            state["unreachable_since_iso"] = _iso(since)
    else:
        if alerted:
            try:
                await _publish(False, "the directory answers again")
                alerted = False
            except Exception:  # noqa: BLE001
                logger.warning("directory reachability clear not published", exc_info=True)
    state.update(alerted=alerted, checked_at=now, checked_at_iso=_iso(now))
    try:
        await _redis_set_json(STATE_KEY, state)
    except Exception:  # noqa: BLE001
        logger.info("directory reachability state not stored (Redis)", exc_info=True)
    return state


async def reachability_loop() -> None:
    """Leader-only loop (started and cancelled with ``directory_drift_task``)."""
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            return
        try:
            await check_once()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.warning("directory reachability check failed", exc_info=True)
        await asyncio.sleep(CHECK_SECONDS)
