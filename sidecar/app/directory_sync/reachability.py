"""Background reachability check of the company directory (W6F-LABA-SIGNIN, LABA-11).

Lab A S48: with the domain controller blackholed, nothing noticed until someone pressed Test
connection, browsed OUs or ran a sync, and the "Directory (AD / LDAP) unreachable" item that
raised is an identity item, which never reaches chat (``notifications/dispatch.py``
``CHAT_CATEGORIES``). Health stayed "all healthy" while every AD user's company sign-in failed.

Every ``CHECK_SECONDS`` on the background leader (``directory_sync/loop.py``):

- Targets: host and port of the LDAP provider's connection URL in Keycloak (the realm the console
  manages). Only ``connectionUrl`` is read; the bind password is never read, used or logged.
  The last targets are kept in Redis (host and port only) for when Keycloak itself is down.
- Check: a plain TCP connect, no bind, ``CONNECT_TIMEOUT_SECONDS`` per address, all addresses at
  once. Any one answering is enough (a second domain controller carries sign-in).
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

from .. import config, database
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
        target = (u.hostname, int(port))
        if target not in out:
            out.append(target)
    return out


async def _connect(host: str, port: int) -> str | None:
    """``None`` when the address accepts a TCP connection, else a short reason."""
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), CONNECT_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        return f"{host}:{port} did not answer within {CONNECT_TIMEOUT_SECONDS:.0f} s"
    except OSError as exc:
        return f"{host}:{port} refused or unreachable ({type(exc).__name__})"
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1.0)
    except Exception:  # noqa: BLE001 — the connect already answered
        pass
    return None


async def probe_targets(targets: list[tuple[str, int]]) -> tuple[bool, str]:
    """``(True, "")`` when any address answers; else ``(False, reasons)``."""
    if not targets:
        return False, "no directory address to check"
    reasons = await asyncio.gather(*[_connect(h, p) for h, p in targets])
    if any(r is None for r in reasons):
        return True, ""
    return False, "; ".join(str(r) for r in reasons)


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
            await _redis_set_json(TARGETS_KEY, {"targets": [list(t) for t in fresh], "saved_at": _now()})
        except Exception:  # noqa: BLE001
            logger.info("directory reachability: targets not kept (Redis)", exc_info=True)
        return fresh
    try:
        kept = await _redis_get_json(TARGETS_KEY)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(kept, dict) or not isinstance(kept.get("targets"), list):
        return None
    return [(str(h), int(p)) for h, p in kept["targets"]]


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
