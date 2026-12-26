"""Merge AM firing + cert gauge + banner (+ ldap/rbi/envoy) for GET."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

import httpx

from .. import database
from ..cert_bands import cert_expiry_band, lifetime_band_thresholds as cert_band_thresholds
from ..redis_call import redis_call_or_none
from .catalog import (
    EVENT_CATALOG,
    RBI_UNAVAILABLE_HOLD_RECORDED_SUMMARY,
    RBI_UNAVAILABLE_HOLD_STOP_FAILED_SUMMARY,
    render_summary,
)
from .policy import RoutingPolicy, load_routing_policy
from .types import BANNER_REDIS_KEY, LDAP_LAST_TEST_REDIS_KEY

logger = logging.getLogger(__name__)

# Inspection leaf and Admin UI defaults (rotator-issued = auto-renewed).
_CERT_LEAF_LIFETIME_DAYS = 30.0
_CERT_ADMIN_UI_LIFETIME_DAYS = 397.0
_AM_CERT_MAP = {
    "CertificateExpiryWarning": "cert.leaf_expiring",
    "CertificateExpiryCritical": "cert.leaf_critical",
    "AdminUICertificateExpiryWarning": "cert.leaf_expiring",
    "AdminUICertificateExpiryCritical": "cert.leaf_critical",
    "InspectionCertificateUnreadable": "cert.leaf_unreadable",
}


def _mgmt_ip() -> str:
    return (os.getenv("SWG_MGMT_IP") or "127.0.0.1").strip() or "127.0.0.1"


def _alertmanager_url() -> str:
    return (os.getenv("ALERTMANAGER_URL") or "http://alertmanager:9093").rstrip("/")


def _prometheus_url() -> str:
    return (os.getenv("DASHBOARD_PROMETHEUS_URL") or os.getenv("PROMETHEUS_URL") or "http://prometheus:9090").rstrip(
        "/"
    )


def _admin_ui_host() -> str:
    fqdn = (os.getenv("SWG_ADMIN_FQDN") or "").strip()
    return fqdn or _mgmt_ip()


def _operator_links() -> dict[str, str]:
    mgmt = _admin_ui_host()
    scheme = (os.getenv("ADMIN_UI_SCHEME") or "http").strip().lower()
    if scheme not in {"http", "https"}:
        raise ValueError("ADMIN_UI_SCHEME must be http or https")
    port = "8443" if scheme == "https" else "8080"
    return {
        "grafana": f"{scheme}://{mgmt}:{port}/grafana/",
        "alertmanager": f"http://{mgmt}:9093",
        # W9-2 (ruling R1): :9090 is loopback only; Prometheus queries go through Grafana Explore.
        "prometheus": f"{scheme}://{mgmt}:{port}/grafana/explore",
    }


# Both open Grafana (the Prometheus link is Grafana Explore, W9-2).
_GRAFANA_LINKS = ("grafana", "prometheus")


async def _links_following_the_switch() -> dict[str, Any]:
    """W9-6 F2: ``links`` without the Grafana links once "Use my monitoring" stopped Grafana (no dead
    link, never "down"). While Grafana still answers, or the state cannot be read, the links stay."""
    from ..own_monitoring import OFF_GRAFANA, off_by_choice

    links = _operator_links()
    if not await off_by_choice("grafana_ha"):
        return {"links": links}
    return {
        "links": {key: url for key, url in links.items() if key not in _GRAFANA_LINKS},
        "links_off": {key: "off_by_choice" for key in _GRAFANA_LINKS},
        "links_honesty": OFF_GRAFANA,
    }


async def _http_json(client: httpx.AsyncClient, url: str) -> Any | None:
    try:
        response = await client.get(url)
        if response.status_code >= 400:
            return None
        return response.json()
    except (httpx.RequestError, ValueError):
        return None


async def _http_ok(client: httpx.AsyncClient, url: str) -> bool:
    try:
        response = await client.get(url)
        return response.status_code < 400
    except httpx.RequestError:
        return False


def _decode_redis(raw: Any) -> Any | None:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return None
    return raw


async def _read_banner() -> dict[str, Any] | None:
    if database.redis_client is None:
        return None
    raw = await redis_call_or_none(database.redis_client.get, BANNER_REDIS_KEY)
    data = _decode_redis(raw)
    return data if isinstance(data, dict) else None


async def _read_ldap_last_test() -> dict[str, Any] | None:
    if database.redis_client is None:
        return None
    raw = await redis_call_or_none(database.redis_client.get, LDAP_LAST_TEST_REDIS_KEY)
    data = _decode_redis(raw)
    return data if isinstance(data, dict) else None


async def _prom_gauge(client: httpx.AsyncClient, query: str) -> float | None:
    url = f"{_prometheus_url()}/api/v1/query"
    try:
        response = await client.get(url, params={"query": query})
        if response.status_code >= 400:
            return None
        payload = response.json()
    except (httpx.RequestError, ValueError):
        return None
    results = ((payload.get("data") or {}).get("result")) or []
    values: list[float] = []
    for row in results:
        try:
            values.append(float((row.get("value") or [None, None])[1]))
        except (TypeError, ValueError, IndexError):
            continue
    if not values:
        return None
    return min(values)


async def _prom_cert_days(client: httpx.AsyncClient) -> float | None:
    """Days left on the inspection leaf (30-day default lifetime)."""
    return await _prom_gauge(client, "swg_cert_days_to_expiry")


async def _prom_admin_ui_cert_days(client: httpx.AsyncClient) -> float | None:
    """Days left on the Admin UI HTTPS leaf (397-day default lifetime). -1 means absent."""
    days = await _prom_gauge(client, "swg_admin_ui_cert_days_to_expiry")
    if days is None or days < 0:
        return None
    return days


async def _prom_admin_ui_auto_renewed(client: httpx.AsyncClient) -> bool | None:
    """Sidecar companion gauge; None when absent (treat as not auto-renewed)."""
    raw = await _prom_gauge(client, "amastan_admin_ui_cert_auto_renewed")
    if raw is None:
        return None
    return float(raw) >= 1.0


async def _prom_admin_ui_lifetime_days(client: httpx.AsyncClient) -> float:
    raw = await _prom_gauge(client, "amastan_admin_ui_cert_lifetime_days")
    if raw is None or float(raw) <= 0:
        return _CERT_ADMIN_UI_LIFETIME_DAYS
    return float(raw)


def _am_alert_row(raw: dict[str, Any]) -> dict[str, Any]:
    labels = raw.get("labels") or {}
    annotations = raw.get("annotations") or {}
    status = raw.get("status") or {}
    name = str(labels.get("alertname") or "")
    return {
        "name": name,
        "severity": str(labels.get("severity") or ""),
        "state": str(status.get("state") or ""),
        "summary": str(annotations.get("summary") or name),
        "description": str(annotations.get("description") or ""),
        "starts_at": str(raw.get("startsAt") or ""),
        "event_id": _AM_CERT_MAP.get(name),
    }


async def _am_firing(client: httpx.AsyncClient) -> tuple[bool, list[dict[str, Any]]]:
    url = f"{_alertmanager_url()}/api/v2/alerts"
    payload = await _http_json(client, url)
    if not isinstance(payload, list):
        return False, []
    firing: list[dict[str, Any]] = []
    for raw in payload:
        if not isinstance(raw, dict):
            continue
        state = str((raw.get("status") or {}).get("state") or "")
        if state not in {"active", "firing"}:
            continue
        firing.append(_am_alert_row(raw))
    return True, firing


def _item(
    event_id: str,
    *,
    sources: list[str],
    fields: dict[str, Any] | None = None,
    summary: str | None = None,
) -> dict[str, Any]:
    entry = EVENT_CATALOG[event_id]
    payload = fields or {}
    return {
        "event_id": event_id,
        "domain": entry.domain.value,
        "severity": entry.default_severity.value,
        "summary": summary or render_summary(event_id, payload),
        "sources": sources,
        "firing": "alertmanager" in sources,
        "fields": payload,
    }


async def collect_notifications(policy: RoutingPolicy | None = None) -> dict[str, Any]:
    """Read-only merge. Does not publish, ack, or regroup Alertmanager."""
    policy = policy or load_routing_policy()
    banner = await _read_banner()
    last_test = await _read_ldap_last_test()
    items_by_id: dict[str, dict[str, Any]] = {}

    def add(item: dict[str, Any]) -> None:
        existing = items_by_id.get(item["event_id"])
        if existing is None:
            items_by_id[item["event_id"]] = item
            return
        sources = list(dict.fromkeys([*(existing.get("sources") or []), *(item.get("sources") or [])]))
        fields = {**(existing.get("fields") or {}), **(item.get("fields") or {})}
        existing.update(item)
        existing["sources"] = sources
        existing["fields"] = fields
        existing["firing"] = "alertmanager" in sources

    timeout = httpx.Timeout(3.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        cert_days = await _prom_cert_days(client)
        admin_ui_days = await _prom_admin_ui_cert_days(client)
        admin_ui_auto = await _prom_admin_ui_auto_renewed(client)
        admin_ui_life = await _prom_admin_ui_lifetime_days(client)
        am_ok, am_alerts = await _am_firing(client)
        envoy_a = os.getenv("DASHBOARD_ENVOY_A_ADMIN", "http://envoy-a:9901").rstrip("/")
        layout = (os.getenv("SWG_LAYOUT") or "ha").strip().lower()
        ha_replicas = layout not in ("standard", "lite")
        envoy_a_ok = await _http_ok(client, f"{envoy_a}/ready")
        # F-171: single-Envoy layouts never probe or count envoy-b.
        if ha_replicas:
            envoy_b = os.getenv("DASHBOARD_ENVOY_B_ADMIN", "http://envoy-b:9901").rstrip("/")
            envoy_b_ok = await _http_ok(client, f"{envoy_b}/ready")
        else:
            envoy_b_ok = True

    def _add_cert_band(days: float | None, *, lifetime: float, auto_renewed: bool = True) -> None:
        if days is None:
            return
        band = cert_expiry_band(days, lifetime_days=lifetime, auto_renewed=auto_renewed)
        if band == "critical":
            add(_item("cert.leaf_critical", sources=["prometheus"], fields={"days_to_expiry": days}))
        elif band == "warn":
            add(_item("cert.leaf_expiring", sources=["prometheus"], fields={"days_to_expiry": days}))

    # Inspection leaf: always auto-renewed by the rotator. -1 = the rotator cannot read it
    # (W2-PF7): its own text, never an "expiry" band.
    if cert_days is not None and cert_days < 0:
        add(_item("cert.leaf_unreadable", sources=["prometheus"], fields={"days_to_expiry": cert_days}))
    else:
        _add_cert_band(cert_days, lifetime=_CERT_LEAF_LIFETIME_DAYS, auto_renewed=True)
    # Admin UI: companion gauge; missing/unknown → not auto-renewed (fail closed).
    _add_cert_band(
        admin_ui_days,
        lifetime=admin_ui_life,
        auto_renewed=bool(admin_ui_auto) if admin_ui_auto is not None else False,
    )

    # CA: lifetime-share via local files when present (no Prom CA days series exists).
    try:
        from ..certificates import _ca_path, _local_status

        if _ca_path().is_file():
            local = _local_status()
            ca = local.get("ca") if isinstance(local, dict) else None
            if isinstance(ca, dict) and ca.get("days_left") is not None:
                _add_cert_band(
                    float(ca["days_left"]),
                    lifetime=float(ca.get("lifetime_days") or 3650.0),
                    auto_renewed=False,
                )
    except Exception:
        logger.debug("CA cert band for notifications failed", exc_info=True)

    for alert in am_alerts:
        event_id = alert.get("event_id")
        if event_id in EVENT_CATALOG:
            add(
                _item(
                    event_id,
                    sources=["alertmanager"],
                    fields={"alertname": alert.get("name"), "days_to_expiry": cert_days},
                    summary=alert.get("summary") or None,
                )
            )

    if not envoy_a_ok or not envoy_b_ok:
        add(
            _item(
                "dataplane.envoy_not_ready",
                sources=["health"],
                fields={"envoy_a_ready": envoy_a_ok, "envoy_b_ready": envoy_b_ok},
            )
        )

    if isinstance(last_test, dict) and last_test.get("ok") is False:
        add(
            _item(
                "identity.ldap_unreachable",
                sources=["ldap"],
                fields={"detail": last_test.get("detail") or "ldap_unreachable", "last_test": last_test},
            )
        )

    rbi_available = True
    try:
        from ..classifier_io import is_rbi_available

        rbi_available = await is_rbi_available()
    except Exception:
        logger.warning("RBI availability probe failed", exc_info=True)
        rbi_available = False
    # W9 Goblin hold bell: a valid hold file names the recorded hold beside a failing probe (advice, read at
    # most 4 KiB; anything unusable is ignored). RULING (CTO) W9 HOLD-BELL OWN_STOP: when the hold could not
    # stop this stack's own Goblin, the old one may still run and the probe pass: shown then too. Same event
    # id, severity and routing.
    from ..rbi.goblin_hold import CAUSE as GOBLIN_HOLD_CAUSE, own_stop_failed, read_goblin_hold

    hold = read_goblin_hold()
    if hold is not None and (not rbi_available or own_stop_failed(hold)):
        template = (
            RBI_UNAVAILABLE_HOLD_STOP_FAILED_SUMMARY if own_stop_failed(hold) else RBI_UNAVAILABLE_HOLD_RECORDED_SUMMARY
        )
        add(
            _item(
                "rbi.unavailable",
                sources=["rbi"],
                fields={
                    "available": bool(rbi_available),
                    "cause": GOBLIN_HOLD_CAUSE,
                    "reason": hold["reason"],
                    "since": hold["since"],
                    "admin_steps": hold["admin_steps"],
                    "support_steps": hold["support_steps"],
                    "own_stop": hold["own_stop"],
                },
                # RULING 1 (W9-HOLD-STEPS-NO-SHELL): the customer steps, then the commands under the support label.
                summary=template.format(
                    since=hold["since"], admin_steps=hold["admin_steps"], support_steps=hold["support_steps"]
                ),
            )
        )
    elif not rbi_available:
        add(_item("rbi.unavailable", sources=["rbi"], fields={"available": False}))

    if banner and banner.get("event_id") in EVENT_CATALOG:
        add(
            _item(
                str(banner["event_id"]),
                sources=["banner"],
                fields=banner.get("fields") if isinstance(banner.get("fields"), dict) else {},
                summary=str(banner.get("summary") or "") or None,
            )
        )

    items = sorted(
        items_by_id.values(),
        key=lambda row: (
            {"critical": 0, "warning": 1, "info": 2}.get(row.get("severity"), 9),
            row.get("event_id") or "",
        ),
    )
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "items": items,
        "banner": banner,
        "cert_days_to_expiry": cert_days,
        "ldap_last_test": last_test,
        "alertmanager": {
            "reachable": am_ok,
            "firing_count": len(am_alerts),
            "alerts": am_alerts,
        },
        **(await _links_following_the_switch()),
        "policy": {
            "version": policy.version,
            "mute": list(policy.mute),
            "source_path": policy.source_path,
        },
    }
