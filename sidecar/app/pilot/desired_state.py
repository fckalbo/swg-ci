"""Desired-State control plane for the Windows SWG Agent."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from .. import config
from ..control_plane_url import validate_control_plane_url
from ..dlp import policy as policy_mod
from ..endpoint_activity import policy as activity_policy
from ..licensing.schema import Feature
from ..licensing.store import resolve_license_context
from .routes import get_pilot_device

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/pilot", tags=["pilot-desired-state"])


def _live_trust() -> dict[str, str]:
    """Populate trust material for Windows agents.

    ``ca_cert_pem`` is the appliance/control-plane CA (``:8443`` pin). When CAs are
    split, ``interception_ca_pem`` is the TLS-bump CA for the OS/browser store.
    """
    try:
        from ..certificates import load_trust_material

        return load_trust_material()
    except Exception:
        logger.debug("trust material unavailable", exc_info=True)
        return {"ca_fingerprint": "", "ca_cert_pem": ""}


class TelemetryAck(BaseModel):
    applied_version: int = 0
    proxy_ok: bool = False
    ca_ok: bool = False
    dns_ok: bool = False
    browser_ok: bool = False
    dlp_spool_depth: int = 0
    ca_fingerprint: str | None = None
    offline_spool_depth: int | None = None
    os: str | None = None
    last_drift: str | None = None
    drift_count: int = 0
    installed_browsers: list[dict[str, str]] = Field(default_factory=list)
    control_plane_url_rejected: bool = False
    # F-002: "pinned" / "missing" (absent from agents older than the pin), and what the agent
    # refused this tick ("ca:bad_signature", "software:chrome:unsigned").
    appliance_pin: str | None = None
    refused: list[str] = Field(default_factory=list)
    # W2-PF11: what the agent verifies :8443 against, and the box-signed next CA it holds during a
    # rotation (lowercase hex SHA-256 of the CA's DER; "" for none). Older agents send neither.
    pinned_ca_sha256: str | None = None
    next_ca_sha256: str | None = None
    # W7-LINUX L7 round 2: the Linux agent's GOARCH; the agent update is offered for it only.
    arch: str | None = None


async def _trust_with_next() -> dict[str, Any]:
    """The live CA(s), and (W2-PF11 / W4-CA) while a new CA is staged the order to trust it
    in addition: ``next_ca = {"ca_cert_pem", "ca_sha256"}`` plus optional
    ``interception_ca_pem`` (same staging channel). Signed by the box key with its own kind
    (software_signing.sign_trust). The agent trusts {pinned, next} for :8443, installs the
    interception CA in the OS/browser store, and promotes next after its first verified
    handshake with a leaf of the new control-plane CA (CTO ruling 23 / founder decision 2)."""
    trust = _live_trust()
    try:
        from ..certificates import staged_ca_for_agents, staged_interception_ca_for_agents
        from .ca_transition import ca_sha256_of_pem

        staged = await staged_ca_for_agents()
        staged_interception = await staged_interception_ca_for_agents()
    except Exception:
        logger.debug("staged CA unavailable", exc_info=True)
        staged = None
        staged_interception = None
    if staged:
        nxt: dict[str, Any] = {"ca_cert_pem": staged, "ca_sha256": ca_sha256_of_pem(staged)}
        if staged_interception:
            nxt["interception_ca_pem"] = staged_interception
        trust["next_ca"] = nxt
    return trust


def _merge_management_bypass(bypass: list[str]) -> list[str]:
    """Always send plane IPs so WinINET does not hairpin Admin UI / Goblin hop / enroll.

    Management (.78 lab) = Admin UI. Data (.79 lab) = Goblin hop :4443, enroll :8010, TLS :8443.
    Without the data IP in ProxyOverride, Edge CONNECT-hairpins Goblin hop through the proxy and
    users never reach the RBI desktop after a chatgpt.com fail-closed page.
    """
    extras = ["localhost", "127.0.0.1", "<local>"]
    mgmt = (getattr(config, "SWG_MGMT_IP", "") or "").strip()
    data = (getattr(config, "SWG_DATA_IP", "") or "").strip()
    if mgmt:
        extras.append(mgmt)
    if data and data != mgmt:
        extras.append(data)
    out: list[str] = []
    seen: set[str] = set()
    for item in list(bypass) + extras:
        key = str(item).strip()
        if not key:
            continue
        lk = key.lower()
        if lk in seen:
            continue
        seen.add(lk)
        out.append(key)
    return out


def _appliance_control_plane_retarget_allowed() -> bool:
    if not getattr(config, "SWG_APPLIANCE_MODE", False):
        return True
    mgmt = (getattr(config, "SWG_MGMT_IP", "") or "").strip()
    if not mgmt:
        logger.warning(
            "control_plane_url suppressed: SWG_APPLIANCE_MODE without SWG_MGMT_IP (fail closed)"
        )
        return False
    return True


# HAProxy publishes the TLS control plane on DATA :8443 (docker-compose.lab-appliance.yml,
# compose/community/appliance-services.yml) and forwards it to SIDECAR_PILOT_TLS_PORT (8002).
_PILOT_TLS_PUBLIC_PORT = 8443


def default_control_plane_url() -> str:
    """Appliance default ``https://<SWG_DATA_IP>:8443``. Configuration only, never a request header."""
    if not getattr(config, "SWG_APPLIANCE_MODE", False):
        return ""
    if not int(getattr(config, "SIDECAR_PILOT_TLS_PORT", 0) or 0):
        return ""
    data = (getattr(config, "SWG_DATA_IP", "") or "").strip()
    if not data:
        return ""
    if ":" in data:
        # validate_control_plane_url normalises to parsed.hostname, which drops IPv6 brackets
        # ("https://fd00::79:8443" cannot be dialled). No default rather than a broken URL.
        return ""
    return f"https://{data}:{_PILOT_TLS_PUBLIC_PORT}"


def resolve_control_plane_url(redis_url: str = "") -> str:
    """Redis profile first, then env, then the appliance default. Empty: agents must not retarget."""
    if not _appliance_control_plane_retarget_allowed():
        return ""
    candidate = (
        (redis_url or "").strip()
        or (getattr(config, "PILOT_CONTROL_PLANE_URL", "") or "").strip()
        or default_control_plane_url()
    )
    if not candidate:
        return ""
    normalized, reason = validate_control_plane_url(candidate)
    if reason:
        logger.warning("control_plane_url rejected (%s): %s", reason, candidate)
        return ""
    return normalized


def _etag(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def _strip_trailing_dot(host: str) -> str:
    text = (host or "").strip()
    while text.endswith(".") and len(text) > 1:
        text = text[:-1]
    return text


def _is_hex_like_label(label: str) -> bool:
    if not label:
        return False
    head = label.lower()
    if head.startswith("0x"):
        head = head[2:]
    return head != "" and all(c in "0123456789abcdef" for c in head)


def _ipv4_attempt(host: str) -> bool:
    if host.isdigit():
        return True
    if ":" in host:
        return True
    parts = host.split(".")
    if not parts or len(parts) > 4:
        return False
    if len(parts) == 4:
        return True
    if parts[-1].isdigit() or _is_hex_like_label(parts[-1]):
        return True
    if any(_is_hex_like_label(p) or p.isdigit() for p in parts):
        return True
    return False


def _strict_ipv4_quad(host: str) -> str | None:
    """Return the quad when host is a strict dotted decimal IPv4; else None (unusable attempt)."""
    if host.count(".") != 3:
        return None
    octets: list[int] = []
    for label in host.split("."):
        if not label.isdecimal():
            return None
        if len(label) > 1 and label.startswith("0"):
            return None
        value = int(label, 10)
        if value > 255:
            return None
        octets.append(value)
    return ".".join(str(o) for o in octets)


def _is_unusable_gateway_host(host: str) -> bool:
    """True for empty hosts, placeholders, loopback, unspecified, link-local, or malformed IP literals."""
    text = _strip_trailing_dot(host)
    if not text:
        return True
    lower = text.lower()
    if lower in ("localhost",):
        return True
    if text.isdigit():
        return True
    if ":" in lower:
        try:
            addr = ipaddress.ip_address(lower.strip("[]"))
        except ValueError:
            return True
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return bool(
            addr.is_loopback
            or addr.is_unspecified
            or addr.is_link_local
            or addr.is_multicast
            or (addr.version == 4 and str(addr).startswith("127."))
        )
    if "." in text and ":" not in text and _ipv4_attempt(text):
        quad = _strict_ipv4_quad(text)
        if quad is None:
            return True
        text = quad
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return True
        if addr.version != 4:
            return True
        if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
            return True
        if text.startswith("127."):
            return True
        return False
    # Hostname: publish as-is (trailing dot already stripped).
    return False


def _appliance_data_gateway_ipv4() -> str:
    """Usable data-plane IPv4 for client-gateway publishing (never loopback)."""
    data = (getattr(config, "SWG_DATA_IP", "") or "").strip()
    if not data or ":" in data:
        return ""
    try:
        addr = ipaddress.ip_address(data)
    except ValueError:
        return ""
    if addr.version != 4 or addr.is_loopback or addr.is_unspecified or addr.is_link_local:
        return ""
    return data


def resolve_client_gateway_host(stored: str) -> str:
    """Publish a real appliance data address, never loopback placeholders (F-002 / W2-I review).

    An empty or missing stored host is left empty (``proxy_mode=none``): no fallback to the data
    address when nothing is configured. A stored placeholder (``127.0.0.1``, ``localhost``, loopback,
    unspecified, link-local, malformed numeric spellings) is replaced by ``SWG_DATA_IP`` when usable,
    otherwise empty. Healthy LAN addresses and hostnames are published unchanged.
    """
    normalized = _strip_trailing_dot(stored)
    if not normalized:
        return ""
    if not _is_unusable_gateway_host(normalized):
        quad = _strict_ipv4_quad(normalized)
        return quad if quad is not None else normalized
    return _appliance_data_gateway_ipv4()


def _device_group_overlay(dlp_pol: dict[str, Any], device_doc: dict[str, Any]) -> dict[str, Any]:
    """Merge optional device_groups[group_id] channel/matrix overlays onto policy copy."""
    groups = dlp_pol.get("device_groups") if isinstance(dlp_pol.get("device_groups"), dict) else {}
    group_ids: list[str] = []
    raw_gid = device_doc.get("device_group") or device_doc.get("device_group_id")
    if raw_gid:
        group_ids.append(str(raw_gid))
    for g in device_doc.get("device_groups") or device_doc.get("ad_groups") or []:
        if g and str(g) not in group_ids:
            group_ids.append(str(g))
    channels = dict(dlp_pol.get("channels") or policy_mod.DEFAULT_CHANNELS)
    matrix = dict(dlp_pol.get("matrix") or policy_mod.DEFAULT_MATRIX)
    applied: list[str] = []
    for gid in group_ids:
        overlay = groups.get(gid)
        if not isinstance(overlay, dict):
            continue
        applied.append(gid)
        if isinstance(overlay.get("channels"), dict):
            channels.update({str(k): str(v) for k, v in overlay["channels"].items()})
        if isinstance(overlay.get("matrix"), dict):
            for sens, row in overlay["matrix"].items():
                if isinstance(row, dict):
                    matrix.setdefault(str(sens), {}).update(row)
    return {"channels": channels, "matrix": matrix, "applied_groups": applied, "group_ids": group_ids}



def firewall_policy(gateway_host: str) -> dict[str, Any]:
    """Windows Firewall soft anti-bypass (PILOT_FIREWALL_LOCK).

    The agent blocks DNS to every resolver except ``approved_dns``. With no approved list the
    only resolver left is the appliance, which answers DNS only when Blocky runs
    (FF_DNS_BLOCKING_ENABLED). Otherwise every PC would lose its real DNS (domain controller:
    logon, file shares, intranet) — so the lock stays off and says why.
    """
    approved = list(getattr(config, "PILOT_FIREWALL_APPROVED_DNS", None) or [])
    wanted = bool(getattr(config, "PILOT_FIREWALL_LOCK", False)) and bool(gateway_host)
    appliance_dns = bool(getattr(config, "FF_DNS_BLOCKING_ENABLED", False))
    if wanted and not approved and not appliance_dns:
        logger.warning(
            "PILOT_FIREWALL_LOCK ignored: set PILOT_FIREWALL_APPROVED_DNS (your DNS servers) "
            "or enable appliance DNS (FF_DNS_BLOCKING_ENABLED) — PCs would lose DNS"
        )
        return {"enabled": False, "approved_dns": [], "disabled_reason": "no_approved_dns"}
    return {
        "enabled": wanted,
        "approved_dns": approved or ([gateway_host] if gateway_host else []),
    }

async def build_desired_state(tenant_id: str, device_id: str) -> dict[str, Any]:
    """Assemble network/trust/dns/browser/dlp snapshot for the agent reconcile loop."""
    ctx = await resolve_license_context()
    dlp_pol = await policy_mod.get_policy(tenant_id)
    visibility = ctx.has_feature(Feature.DLP_ENDPOINT_VISIBILITY) or ctx.has_feature(Feature.DLP_SCANNING)
    enforce = ctx.has_feature(Feature.DLP_ENDPOINT_ENFORCE)

    # Gateway profile for PAC. Admin UI writes swg:client_gateway_profile;
    # older desired-state used swg:client_gateway:global. Read profile first.
    # Default ports are HAProxy :80/:443 — never Admin UI :8080.
    gateway_host = (getattr(config, "PILOT_DEFAULT_GATEWAY_HOST", "") or "").strip()
    http_port = int(getattr(config, "PILOT_DEFAULT_HTTP_PORT", 80) or 80)
    https_port = int(getattr(config, "PILOT_DEFAULT_HTTPS_PORT", 443) or 443)
    redis_control_plane = ""
    bypass: list[str] = []
    device_doc: dict[str, Any] = {}
    try:
        from .. import database
        from ..redis_call import redis_call_or_none

        if database.redis_client is not None:
            gw = None
            for key in (
                "swg:client_gateway_profile",
                "swg:client_gateway:global",
            ):
                raw = await redis_call_or_none(database.redis_client.get, key)
                if not raw:
                    continue
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and (
                    parsed.get("gateway_host") or parsed.get("http_port")
                ):
                    gw = parsed
                    break
            if gw:
                gateway_host = str(gw.get("gateway_host") or gateway_host)
                http_port = int(gw.get("http_port") or http_port)
                https_port = int(gw.get("https_port") or https_port)
                bypass = list(gw.get("bypass_list") or [])
                redis_control_plane = str(gw.get("control_plane_url") or "")
        coll = database.authenticated_collection("pilot_endpoints")
        if coll is not None:
            device_doc = await coll.find_one({"device_id": device_id, "tenant_id": tenant_id}) or {}
    except Exception:
        logger.debug("desired-state gateway/device lookup failed", exc_info=True)

    gateway_host = resolve_client_gateway_host(gateway_host)
    bypass = _merge_management_bypass(bypass)
    overlay = _device_group_overlay(dlp_pol, device_doc)
    version = int(dlp_pol.get("version") or 1)
    from ..browser_catalog.policy import browser_policy_keys
    from ..browser_catalog.deploy import FORMAT_BY_OS, desired_software, device_platform

    software = {"browsers": [], "available": []}
    platform = device_platform(device_doc)
    if platform is not None:
        # W7 row 14: each PC is offered the installers of its own platform only (.msi for Windows,
        # .deb for Linux); every row says it, and the signature below binds it.
        try:
            # Relative URL: agent joins against its enrolled data-plane server (.79:8010).
            software = await desired_software(tenant_id, device_id, os_name=platform[0], arch=platform[1])
        except Exception:
            logger.debug("desired-state software lookup failed", exc_info=True)
        fmt = FORMAT_BY_OS[platform[0]]
        software = {
            key: [r for r in (software.get(key) or []) if str(r.get("format") or "msi") == fmt]
            for key in ("browsers", "available")
        }
    # W7-LINUX L7 (row 17): a Linux PC is offered its own agent's update, signed below with the
    # other rows; Windows never sees the row (and never installs from "available").
    try:
        from .agent_update import linux_update_row

        agent_row = await linux_update_row(device_doc)
        if agent_row:
            software = {**software, "available": [*(software.get("available") or []), agent_row]}
    except Exception:
        logger.warning("desired-state: Linux agent update row skipped", exc_info=True)
    body: dict[str, Any] = {
        "version": version,
        "control_plane_url": resolve_control_plane_url(redis_control_plane),
        "identity": {
            "tenant_id": tenant_id,
            "profile": str(device_doc.get("profile") or "corp-default"),
            "ad_groups": list(overlay["group_ids"]),
            "device_group": device_doc.get("device_group") or device_doc.get("device_group_id"),
            "device_id": device_id,
        },
        "network": {
            "proxy_mode": "direct" if gateway_host else "none",
            "pac_url": "",
            "gateway_host": gateway_host,
            "http_port": http_port,
            "https_port": https_port,
            "bypass": bypass,
            "lock_user_changes": True,
        },
        "trust": await _trust_with_next(),
        "dns": {
            "mode": "none",
            "force_appliance_resolver": False,
            "resolver_host": gateway_host or "",
        },
        "firewall": firewall_policy(gateway_host),
        "browser": browser_policy_keys(gateway=bool(gateway_host)),
        "software": software,
        "dlp": {
            "visibility": bool(visibility),
            "enforce": bool(enforce and (dlp_pol.get("endpoint") or {}).get("enforce", True)),
            "sync_roots": list(dlp_pol.get("sync_folder_roots") or ["OneDrive", "Dropbox", "Box"]),
            "matrix": overlay["matrix"],
            "channels": overlay["channels"],
            "device_group_overlays": overlay["applied_groups"],
        },
        "telemetry": {
            "interval_sec": 60,
            "levels": ["action", "drift", "dlp"],
        },
        # W7 AS-1: on only when every appliance switch is on; this PC's enabled users only. Off on
        # any failure. Not in the bootstrap view (strict :8001), so the agent reads it off there.
        "activity": await activity_policy.desired_block(tenant_id, device_doc, ctx),
    }
    # The agent installs a CA or a package only when the box key it pinned signed it (F-002).
    from .software_signing import sign_desired_state

    await sign_desired_state(body)
    # Pending Goblin hop RBI launch (CONNECT 403 is invisible in Edge — agent should open URL).
    try:
        from ..rbi_pending import peek_rbi_launch

        last_ip = ""
        telem = device_doc.get("telemetry") if isinstance(device_doc, dict) else None
        if isinstance(telem, dict):
            last_ip = str(telem.get("client_ip") or telem.get("last_ip") or "").strip()
        if not last_ip and isinstance(device_doc, dict):
            last_ip = str(device_doc.get("last_ip") or device_doc.get("client_ip") or "").strip()
        pending = await peek_rbi_launch(client_ip=last_ip or None, device_id=device_id)
        if pending and pending.get("url"):
            body["rbi_launch"] = {
                "id": pending.get("id") or "",
                "url": pending["url"],
                "dest_host": pending.get("dest_host") or "",
            }
    except Exception:
        logger.debug("desired-state rbi_launch peek failed", exc_info=True)
    body["etag"] = _etag(body)
    return body


def bootstrap_view(body: dict[str, Any]) -> dict[str, Any]:
    """What strict 8001 (HTTP :8010) serves: enough for the agent to move to :8443.

    Every dropped section is a no-op in the agent (pilot-connector/internal/domain/diff.go):
    empty proxy_mode is "none" (:17-27), empty trust installs nothing (:46), empty dns is "none"
    like the full state (:62-81), no browser keys / software / dlp visibility means no action.
    Firewall is the exception: an empty fingerprint deletes a PC's existing rules
    (engine/firewall/platform_windows.go:27-30), so while the lock is on the view keeps exactly
    the FirewallFingerprint inputs (domain/firewall_fp.go) and nothing else: the agent's
    firewall outcome is then the same as with the full state (a new PC gets the lock one tick
    early instead of a locked PC losing it). Agent code does not gate on version or etag.
    """
    view: dict[str, Any] = {
        "version": body.get("version"),
        "control_plane_url": body.get("control_plane_url") or "",
    }
    if body.get("control_plane_url_signature"):
        view["control_plane_url_signature"] = body["control_plane_url_signature"]
    # F-115: an agent that already holds a v2 control-plane high-water refuses v1-only
    # bootstrap (control_plane:old_form). Copy the v2 fields the full state already signed.
    if body.get("control_plane_url_signature_v2"):
        view["control_plane_url_signature_v2"] = body["control_plane_url_signature_v2"]
    if body.get("control_plane_counter") is not None:
        view["control_plane_counter"] = body["control_plane_counter"]
    if body.get("control_plane_issued_at"):
        view["control_plane_issued_at"] = body["control_plane_issued_at"]
    firewall = body.get("firewall") or {}
    if firewall.get("enabled"):
        network = body.get("network") or {}
        view["firewall"] = {k: firewall.get(k) for k in ("enabled", "approved_dns")}
        view["network"] = {k: network.get(k) for k in ("gateway_host", "http_port", "https_port")}
        view["dns"] = {"resolver_host": (body.get("dns") or {}).get("resolver_host") or ""}
    view["etag"] = _etag(view)
    return view


def _strict_http_listener(request: Request) -> bool:
    """True on the HTTP enrol listener under strict. Socket port, never Host / X-Forwarded-*."""
    port = (request.scope.get("server") or (None, None))[1]
    data_port = int(getattr(config, "SIDECAR_DATA_PLANE_PORT", 0) or 0)
    return bool(getattr(config, "PILOT_HTTP_STRICT", False)) and bool(data_port) and port == data_port


async def _record_desired_proxy_mode(device: dict[str, Any], body: dict[str, Any]) -> None:
    """Keep on the endpoint what this appliance tells the PC to do with its proxy.

    "none" means the appliance has no client gateway address: the agent sets no proxy and the PC
    is off the path whatever proxy_ok an older agent reports (hunt-p2-agent round 2). Written only
    when it changes.
    """
    mode = str((body.get("network") or {}).get("proxy_mode") or "")
    try:
        from .. import database

        coll = database.authenticated_collection("pilot_endpoints")
        if coll is not None:
            await coll.update_one(
                {"device_id": device["device_id"], "tenant_id": device["tenant_id"], "desired_proxy_mode": {"$ne": mode}},
                {"$set": {"desired_proxy_mode": mode}},
            )
    except Exception:
        logger.debug("desired_proxy_mode record failed", exc_info=True)


@router.get("/desired-state")
async def get_desired_state(
    request: Request,
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, Any]:
    """Versioned Desired State for the endpoint reconcile loop (bootstrap view on strict 8001)."""
    body = await build_desired_state(device["tenant_id"], device["device_id"])
    await _record_desired_proxy_mode(device, body)
    if _strict_http_listener(request) and device["device_id"] not in config.PILOT_HTTP_VALVE_DEVICES:
        return bootstrap_view(body)
    return body


def _bootstrap_ack_fields(body: TelemetryAck, existing: dict[str, Any], now: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """($set fields, merged doc) for an ack of the bootstrap view (strict 8001, not on the valve list).

    The bootstrap view carries no proxy, CA or browser obligation, so the agent's proxy_ok / ca_ok
    say nothing about the PC. Such a PC is stuck on :8010 (probe to :8443 failed): record the ack as
    bootstrap-only and withdraw the proxy claim so the endpoint is not shown protected (review
    P2-1). Earlier :8443 telemetry (CA fingerprint, browsers) is kept; a full ack replaces it all.
    """
    ack = {
        "bootstrap_only": True,
        "applied_version": body.applied_version,
        "proxy_ok": False,
        "control_plane_url_rejected": body.control_plane_url_rejected,
        "last_drift": body.last_drift,
        "updated_at": now,
    }
    telem_update = {
        "proxy_ok": False,
        "bootstrap_only": True,
        "control_plane_url_rejected": body.control_plane_url_rejected,
        "updated_at": now,
    }
    set_fields: dict[str, Any] = {"desired_state_ack": ack}
    telem = existing.get("telemetry") if isinstance(existing.get("telemetry"), dict) else {}
    if "telemetry" not in existing or isinstance(existing.get("telemetry"), dict):
        set_fields.update({f"telemetry.{k}": v for k, v in telem_update.items()})
    else:
        # telemetry is null / not a sub-document: Mongo cannot $set a dotted path in it.
        set_fields["telemetry"] = dict(telem_update)
    merged = {**existing, "desired_state_ack": ack, "telemetry": {**telem, **telem_update}}
    return set_fields, merged


@router.post("/desired-state/ack")
async def ack_desired_state(
    request: Request,
    body: TelemetryAck,
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, Any]:
    """Accept applied_version + drift telemetry from the agent (bootstrap-only on strict 8001)."""
    try:
        from .. import database
        from ..util.timezone import utc_now
        from .protection import compute_protection_state

        coll = database.authenticated_collection("pilot_endpoints")
        if coll is not None and _strict_http_listener(request) and (
            device["device_id"] not in config.PILOT_HTTP_VALVE_DEVICES
        ):
            key = {"device_id": device["device_id"], "tenant_id": device["tenant_id"]}
            existing = await coll.find_one(key) or {}
            set_fields, merged = _bootstrap_ack_fields(body, existing, utc_now())
            set_fields["protection_state"] = compute_protection_state(merged)
            await coll.update_one(key, {"$set": set_fields})
        elif coll is not None:
            dump = body.model_dump()
            if dump.get("offline_spool_depth") is None:
                dump["offline_spool_depth"] = dump.get("dlp_spool_depth", 0)
            from ..browser_catalog.inventory import normalize_installed

            installed = normalize_installed(body.installed_browsers)
            telem = {
                "proxy_ok": body.proxy_ok,
                "ca_ok": body.ca_ok,
                "dns_ok": body.dns_ok,
                "browser_ok": body.browser_ok,
                "dlp_spool_depth": body.dlp_spool_depth,
                "offline_spool_depth": dump["offline_spool_depth"],
                "os": body.os,
                "installed_browsers": installed,
                "control_plane_url_rejected": body.control_plane_url_rejected,
                "updated_at": utc_now(),
            }
            if body.ca_fingerprint:
                telem["ca_fingerprint"] = body.ca_fingerprint[:128]
            # An agent that has not pinned this appliance verifies nothing it is sent and refuses
            # CA and package changes: it needs the agent update (F-002).
            pin_state = body.appliance_pin if body.appliance_pin in ("pinned", "missing") else "unknown"
            telem["appliance_pin"] = pin_state
            telem["needs_agent_update"] = pin_state != "pinned"
            telem["refused"] = [str(code)[:128] for code in body.refused[:32]]
            if body.pinned_ca_sha256 is not None or body.next_ca_sha256 is not None:
                from .ca_transition import clean_sha256

                telem["pinned_ca_sha256"] = clean_sha256(body.pinned_ca_sha256)
                telem["next_ca_sha256"] = clean_sha256(body.next_ca_sha256)
            set_fields: dict[str, Any] = {
                "desired_state_ack": dump,
                "telemetry": telem,
                "installed_browsers": installed,
            }
            if body.os:
                set_fields["os"] = body.os[:64]
            if body.arch in ("amd64", "arm64"):
                set_fields["arch"] = body.arch
            # Peek current doc for state derivation after merge
            existing = await coll.find_one(
                {"device_id": device["device_id"], "tenant_id": device["tenant_id"]}
            ) or {}
            merged = {**existing, **set_fields}
            set_fields["protection_state"] = compute_protection_state(merged)
            await coll.update_one(
                {"device_id": device["device_id"], "tenant_id": device["tenant_id"]},
                {"$set": set_fields},
            )
    except Exception:
        logger.debug("desired-state ack persist failed", exc_info=True)
    return {"status": "ok", "device_id": device["device_id"], "applied_version": body.applied_version}
