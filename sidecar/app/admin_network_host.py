"""Admin API: appliance network capabilities, host interface façade, client gateway profile."""

from __future__ import annotations

import ipaddress
import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, status
from redis.exceptions import RedisError
import httpx

from . import config, database
from .admin_audit_chain import append_admin_audit_entry
from .admin_rate_limit import with_write_limit
from .auth import Identity, require_role
from .classifier_utils import sanitize_url_for_logging
from .models import ClassifyRequest
from .policy.deps import get_classifier_facade
from .policy.models import PolicyOutcome
from .policy.service import PolicyService
from .appliance_setup import invalidate_setup_cache
from .host_agent_client import (
    apply_network,
    confirm_network,
    fetch_host_interface,
    fetch_interfaces,
    fetch_network_applied,
    fetch_network_desired,
    fetch_network_status,
    put_network_desired,
    rollback_network,
)
from .models.network_host import (
    ClientGatewayPutRequest,
    ClientGatewayResponse,
    NetworkCapabilitiesResponse,
    NetworkDesiredDocument,
    NetworkStatusResponse,
    PlaneIsolationView,
    is_management_ipv4,
)
from .network_roles import (
    overlay_desired_management_role,
    overlay_interface_management_role,
    overlay_isolation_role_addrs,
)
from .plane_isolation import persist_isolation_view, view_from_doc

logger = logging.getLogger(__name__)

router = APIRouter()

CLIENT_GATEWAY_REDIS_KEY = "swg:client_gateway_profile"
CLIENT_GATEWAY_UPDATED_KEY = "swg:client_gateway_profile_updated_at"
# Legacy key read by older desired-state builds; dual-write so PAC stays in sync.
CLIENT_GATEWAY_DESIRED_STATE_REDIS_KEY = "swg:client_gateway:global"
DEFAULT_CLIENT_GATEWAY = {
    "gateway_host": "",
    "http_port": 80,
    "https_port": 443,
    "bypass_list": ["localhost", "127.0.0.1", "*.local"],
}
_PLACEHOLDER_GATEWAY_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _capabilities_payload() -> NetworkCapabilitiesResponse:
    return NetworkCapabilitiesResponse(
        host_network_manageable=config.SWG_APPLIANCE_MODE,
        appliance_mode=config.SWG_APPLIANCE_MODE,
        host_agent_socket=config.SWG_HOST_AGENT_SOCKET,
        setup_required=False,
        network_state=None,
    )


async def _capabilities_payload_live() -> NetworkCapabilitiesResponse:
    base = _capabilities_payload()
    if not config.SWG_APPLIANCE_MODE:
        return base
    status_body = await fetch_network_status()
    return NetworkCapabilitiesResponse(
        host_network_manageable=config.SWG_APPLIANCE_MODE,
        appliance_mode=config.SWG_APPLIANCE_MODE,
        host_agent_socket=config.SWG_HOST_AGENT_SOCKET,
        setup_required=status_body.setup_required,
        network_state=status_body.state,
    )


def _default_client_gateway_response() -> ClientGatewayResponse:
    return ClientGatewayResponse(
        gateway_host=DEFAULT_CLIENT_GATEWAY["gateway_host"],
        http_port=DEFAULT_CLIENT_GATEWAY["http_port"],
        https_port=DEFAULT_CLIENT_GATEWAY["https_port"],
        bypass_list=list(DEFAULT_CLIENT_GATEWAY["bypass_list"]),
        updated_at=None,
    )


async def _read_client_gateway() -> ClientGatewayResponse:
    raw = await database.redis_client.get(CLIENT_GATEWAY_REDIS_KEY)
    updated = await database.redis_client.get(CLIENT_GATEWAY_UPDATED_KEY)
    if not raw:
        return _default_client_gateway_response()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("Invalid JSON in %s — returning defaults", CLIENT_GATEWAY_REDIS_KEY)
        return _default_client_gateway_response()
    if not isinstance(data, dict):
        return _default_client_gateway_response()
    try:
        body = ClientGatewayPutRequest.model_validate(data)
    except ValueError as exc:
        logger.warning("Stored client gateway profile invalid: %s", exc)
        return _default_client_gateway_response()
    return ClientGatewayResponse(
        gateway_host=body.gateway_host,
        http_port=body.http_port,
        https_port=body.https_port,
        bypass_list=body.bypass_list,
        upstream_parent_proxy_host=body.upstream_parent_proxy_host,
        upstream_parent_proxy_port=body.upstream_parent_proxy_port,
        control_plane_url=body.control_plane_url or "",
        updated_at=updated,
    )


def _is_placeholder_gateway_host(host: str) -> bool:
    normalized = host.strip().lower()
    return not normalized or normalized in _PLACEHOLDER_GATEWAY_HOSTS


def resolve_published_gateway_host(stored: str, suggested: str | None) -> str:
    """Address agents and exports should use — never a PC-local placeholder."""
    text = str(stored or "").strip()
    if not _is_placeholder_gateway_host(text):
        return text
    return str(suggested or "").strip()


def _pick_gateway_ipv4_from_desired(doc: NetworkDesiredDocument) -> str | None:
    if doc.data and doc.data.enabled:
        data = doc.data
        if not data.dhcp4 and data.ipv4:
            return str(data.ipv4.address)
    mgmt = doc.management
    if not mgmt.dhcp4 and mgmt.ipv4:
        return str(mgmt.ipv4.address)
    return None


def _usable_gateway_ipv4(raw: object) -> str | None:
    """A literal IPv4 a staff PC can reach: not loopback, unspecified, link-local or multicast,
    and not the management address (finding 19: the data role carries the proxy).

    On a PC, 127.0.0.1 means the PC itself (F-087: the panel said "enrol against
    http://127.0.0.1:8010"). Names are not accepted here: this is the suggested address only.
    """
    text = str(raw or "").strip()
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
        return None
    if is_management_ipv4(ip):
        return None
    return str(ip)


async def _resolve_appliance_gateway_ipv4() -> str | None:
    """Address staff PCs use for the proxy and enrolment (``suggested_gateway_host``), F-087.

    Appliance mode only. ``SWG_DATA_IP`` first: the data-plane publishes (HAProxy :80/:443,
    enrolment :8010, control :8443) bind to it, and reading it needs no host agent (the Lite
    image ships none, so this used to come back empty). Then the host agent's applied network
    document, then its interface. Never loopback; never the request's Host or X-Forwarded-*.
    """
    if not config.SWG_APPLIANCE_MODE:
        return None
    data_ip = _usable_gateway_ipv4(getattr(config, "SWG_DATA_IP", ""))
    if data_ip:
        return data_ip
    status_body = await fetch_network_status()
    if status_body.setup_required or not status_body.agent_reachable:
        return None
    applied = await fetch_network_applied()
    if applied:
        picked = _usable_gateway_ipv4(_pick_gateway_ipv4_from_desired(applied))
        if picked:
            return picked
    iface = await fetch_host_interface()
    if iface.ipv4:
        return _usable_gateway_ipv4(iface.ipv4.address)
    return None


async def _enrich_client_gateway_response(base: ClientGatewayResponse) -> ClientGatewayResponse:
    suggested = await _resolve_appliance_gateway_ipv4()
    published = resolve_published_gateway_host(base.gateway_host, suggested)
    return ClientGatewayResponse(
        gateway_host=published,
        http_port=base.http_port,
        https_port=base.https_port,
        bypass_list=base.bypass_list,
        upstream_parent_proxy_host=base.upstream_parent_proxy_host,
        upstream_parent_proxy_port=base.upstream_parent_proxy_port,
        control_plane_url=base.control_plane_url or "",
        updated_at=base.updated_at,
        suggested_gateway_host=suggested,
    )


async def _raw_gateway_host_in_redis() -> str:
    raw = await database.redis_client.get(CLIENT_GATEWAY_REDIS_KEY)
    if not raw:
        return ""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return ""
    if isinstance(data, dict):
        return str(data.get("gateway_host") or "").strip()
    return ""


async def _write_client_gateway_redis(body: ClientGatewayPutRequest) -> str:
    payload = body.model_dump(mode="json")
    now = datetime.now(timezone.utc).isoformat()
    raw_json = json.dumps(payload)
    await database.redis_client.set(CLIENT_GATEWAY_REDIS_KEY, raw_json)
    await database.redis_client.set(CLIENT_GATEWAY_DESIRED_STATE_REDIS_KEY, raw_json)
    await database.redis_client.set(CLIENT_GATEWAY_UPDATED_KEY, now)
    return now


# F-121: one compare-and-set — only replace a missing/placeholder gateway_host.
_CLIENT_GATEWAY_PLACEHOLDER_CAS_LUA = """
local raw = redis.call('GET', KEYS[1])
local host = ''
if raw then
  local m = string.match(raw, '"gateway_host"%s*:%s*"([^"]*)"')
  if m then host = m end
end
host = string.lower((string.gsub(host, '^%s+', '')))
host = (string.gsub(host, '%s+$', ''))
if host ~= '' and host ~= '127.0.0.1' and host ~= 'localhost' and host ~= '::1' then
  return 0
end
redis.call('SET', KEYS[1], ARGV[1])
redis.call('SET', KEYS[2], ARGV[1])
redis.call('SET', KEYS[3], ARGV[2])
return 1
"""


async def _cas_write_client_gateway_if_placeholder(body: ClientGatewayPutRequest) -> str | None:
    """Atomically write the profile only while gateway_host is still a placeholder. None = lost race."""
    now = datetime.now(timezone.utc).isoformat()
    raw_json = json.dumps(body.model_dump(mode="json"))
    written = await database.redis_client.eval(
        _CLIENT_GATEWAY_PLACEHOLDER_CAS_LUA,
        3,
        CLIENT_GATEWAY_REDIS_KEY,
        CLIENT_GATEWAY_DESIRED_STATE_REDIS_KEY,
        CLIENT_GATEWAY_UPDATED_KEY,
        raw_json,
        now,
    )
    if int(written or 0) != 1:
        return None
    return now


async def _persist_client_gateway(
    body: ClientGatewayPutRequest,
    principal: Identity,
    *,
    audit_action: str = "client_gateway_put",
) -> str:
    now = await _write_client_gateway_redis(body)
    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action=audit_action,
        details={
            "gateway_host": body.gateway_host,
            "http_port": body.http_port,
            "https_port": body.https_port,
            "bypass_count": len(body.bypass_list),
            "upstream_parent_proxy_host": body.upstream_parent_proxy_host,
            "upstream_parent_proxy_port": body.upstream_parent_proxy_port,
            "control_plane_url": body.control_plane_url or "",
        },
    )
    return now


async def _materialize_client_gateway_placeholder_cas(
    principal: Identity,
    suggested: str,
    *,
    audit_action: str,
    system_actor: bool,
) -> None:
    if not suggested:
        return
    current = await _read_client_gateway()
    if not _is_placeholder_gateway_host(current.gateway_host):
        return
    body = ClientGatewayPutRequest(
        gateway_host=suggested,
        http_port=current.http_port,
        https_port=current.https_port,
        bypass_list=current.bypass_list,
        upstream_parent_proxy_host=current.upstream_parent_proxy_host,
        upstream_parent_proxy_port=current.upstream_parent_proxy_port,
        control_plane_url=current.control_plane_url or "",
    )
    try:
        now = await _cas_write_client_gateway_if_placeholder(body)
        if now is None:
            return
        await append_admin_audit_entry(
            database.admin_audit_collection,
            meta_coll=database.admin_audit_meta_collection,
            user_id="system" if system_actor else principal.user_id,
            tenant_id=_tenant(principal),
            action=audit_action,
            details={
                "gateway_host": body.gateway_host,
                "http_port": body.http_port,
                "https_port": body.https_port,
                "bypass_count": len(body.bypass_list),
                **(
                    {"triggered_by_user_id": principal.user_id, "updated_at": now}
                    if system_actor
                    else {
                        "upstream_parent_proxy_host": body.upstream_parent_proxy_host,
                        "upstream_parent_proxy_port": body.upstream_parent_proxy_port,
                        "control_plane_url": body.control_plane_url or "",
                    }
                ),
            },
        )
    except RedisError as exc:
        logger.warning("Client gateway auto-sync failed: %s", exc)


async def _sync_client_gateway_if_placeholder(
    principal: Identity,
    *,
    audit_action: str = "client_gateway_auto_sync",
) -> None:
    suggested = await _resolve_appliance_gateway_ipv4()
    if not suggested:
        return
    await _materialize_client_gateway_placeholder_cas(
        principal, suggested, audit_action=audit_action, system_actor=False
    )


async def _sync_client_gateway_on_get(principal: Identity) -> None:
    """GET materialisation: SWG_DATA_IP only, system audit, compare-and-set."""
    suggested = _usable_gateway_ipv4(getattr(config, "SWG_DATA_IP", ""))
    if not suggested:
        return
    await _materialize_client_gateway_placeholder_cas(
        principal, suggested, audit_action="client_gateway_get_sync", system_actor=True
    )


async def _sync_client_gateway_after_network_confirm(principal: Identity) -> None:
    await _sync_client_gateway_if_placeholder(principal, audit_action="client_gateway_auto_sync")


def _require_appliance_mode() -> None:
    if not config.SWG_APPLIANCE_MODE:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="appliance network API requires SWG_APPLIANCE_MODE=1",
        )


def _view_from_runtime_env() -> PlaneIsolationView:
    """Fallback when the host agent has no document: what Setup wrote into SWG_*_IP."""
    from .network_roles import data_role_ip, management_role_ip

    mgmt = management_role_ip()
    data = data_role_ip()
    if mgmt and data and mgmt != data:
        return PlaneIsolationView(
            mode="isolated",
            can_isolate=True,
            data_enabled=True,
            management_address=mgmt,
            data_address=data,
            management_prefixes=[f"{mgmt}/32"],
            source="runtime_env",
        )
    if mgmt or data:
        return PlaneIsolationView(
            mode="linked",
            can_isolate=bool(mgmt and data),
            data_enabled=False,
            management_address=mgmt or data or None,
            data_address=data if data and data != mgmt else None,
            management_prefixes=[f"{mgmt}/32"] if mgmt else [],
            source="runtime_env",
        )
    return PlaneIsolationView(mode="linked", can_isolate=False, source="none")


def _fill_missing_role_addrs(view: PlaneIsolationView) -> PlaneIsolationView:
    """Ensure the Network page shows Setup's SWG_*_IP when a snapshot omitted them (F-077)."""
    from .network_roles import data_role_ip, management_role_ip

    mgmt = management_role_ip()
    data = data_role_ip()
    updates: dict = {}
    if mgmt and not view.management_address:
        updates["management_address"] = mgmt
        prefixes = [f"{mgmt}/32", *list(view.management_prefixes or [])]
        updates["management_prefixes"] = list(dict.fromkeys(prefixes))
    if data and not view.data_address and data != (updates.get("management_address") or view.management_address):
        updates["data_address"] = data
    if not updates:
        return view
    return view.model_copy(update=updates)


async def _isolation_view() -> PlaneIsolationView:
    # Prefer applied (what Setup / last confirm wrote), then desired (trial), then Redis, then env.
    applied = await fetch_network_applied()
    if applied is not None:
        return _fill_missing_role_addrs(
            overlay_isolation_role_addrs(view_from_doc(applied, source="applied"))
        )
    desired = await fetch_network_desired()
    if desired is not None:
        return _fill_missing_role_addrs(
            overlay_isolation_role_addrs(view_from_doc(desired, source="desired"))
        )
    from .plane_isolation import load_isolation_view

    redis_view = await load_isolation_view()
    if redis_view.source not in ("none", ""):
        return _fill_missing_role_addrs(overlay_isolation_role_addrs(redis_view))
    return overlay_isolation_role_addrs(_view_from_runtime_env())


async def _persist_isolation_snapshot(*, prefer: str = "desired") -> None:
    """Publish prefixes for the classify hot path. Rollback must use applied, not the trial desired."""
    if prefer == "applied":
        doc = await fetch_network_applied()
        await persist_isolation_view(
            overlay_isolation_role_addrs(view_from_doc(doc, source="applied" if doc else "none"))
        )
        return
    await persist_isolation_view(await _isolation_view())


@router.get("/admin/network/capabilities")
async def network_capabilities_get(
    principal: Identity = Depends(require_role("admin")),
) -> NetworkCapabilitiesResponse:
    """Return appliance-mode capability flags for the Network workspace (admins may read)."""
    _ = principal
    return await _capabilities_payload_live()


@router.get("/admin/network/interface")
async def network_interface_get(
    principal: Identity = Depends(require_role("superadmin")),
):
    """Read-only host NIC status via the privileged host agent Unix socket."""
    _require_appliance_mode()
    status_body = overlay_interface_management_role(await fetch_host_interface())
    return status_body.model_dump(mode="json")


@router.get("/admin/network/status", response_model=NetworkStatusResponse)
async def network_status_get(
    principal: Identity = Depends(require_role("superadmin")),
) -> NetworkStatusResponse:
    """Provisioning state machine snapshot from host-agent."""
    _require_appliance_mode()
    return await fetch_network_status()


@router.get("/admin/network/interfaces")
async def network_interfaces_get(
    principal: Identity = Depends(require_role("superadmin")),
):
    """Discovered physical NICs from host-agent."""
    _require_appliance_mode()
    ifaces = await fetch_interfaces()
    return [i.model_dump(mode="json") for i in ifaces]


@router.put("/admin/network/desired")
async def network_desired_put(
    req: NetworkDesiredDocument,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Persist dual-NIC production network intent to host-agent."""
    _require_appliance_mode()
    saved = await put_network_desired(req)
    invalidate_setup_cache()
    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="network_desired_put",
        details={
            "mgmt_interface": req.management.interface,
            "data_enabled": bool(req.data and req.data.enabled),
            "plane_isolation": req.plane_isolation,
        },
    )
    return saved.model_dump(mode="json")


@router.post("/admin/network/apply")
async def network_apply_post(
    principal: Identity = Depends(require_role("superadmin")),
):
    """Start netplan try trial via host-agent."""
    _require_appliance_mode()
    try:
        result = await apply_network()
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=exc.response.status_code, detail=exc.response.text) from exc
    invalidate_setup_cache()
    await _persist_isolation_snapshot(prefer="desired")
    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="network_apply",
        details=result,
    )
    return result


@router.post("/admin/network/confirm")
async def network_confirm_post(
    principal: Identity = Depends(require_role("superadmin")),
):
    """Commit netplan trial after operator verification."""
    _require_appliance_mode()
    try:
        result = await confirm_network()
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=exc.response.status_code, detail=exc.response.text) from exc
    invalidate_setup_cache()
    await _sync_client_gateway_after_network_confirm(principal)
    await _persist_isolation_snapshot(prefer="applied")
    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="network_confirm",
        details=result,
    )
    return result


@router.post("/admin/network/rollback")
async def network_rollback_post(
    principal: Identity = Depends(require_role("superadmin")),
):
    """Abort netplan trial and restore last applied configuration."""
    _require_appliance_mode()
    try:
        result = await rollback_network()
    except httpx.HTTPStatusError as exc:
        raise HTTPException(status_code=exc.response.status_code, detail=exc.response.text) from exc
    invalidate_setup_cache()
    await _persist_isolation_snapshot(prefer="applied")
    await append_admin_audit_entry(
        database.admin_audit_collection,
        meta_coll=database.admin_audit_meta_collection,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action="network_rollback",
        details=result,
    )
    return result


@router.get("/admin/network/desired")
async def network_desired_get(
    principal: Identity = Depends(require_role("superadmin")),
):
    """Current desired dual-NIC document from host-agent."""
    _require_appliance_mode()
    doc = await fetch_network_desired()
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="desired network not set")
    return overlay_desired_management_role(doc).model_dump(mode="json")


@router.get("/admin/network/isolation", response_model=PlaneIsolationView)
async def network_isolation_get(
    principal: Identity = Depends(require_role("admin")),
) -> PlaneIsolationView:
    """Isolated vs Linked snapshot using live interface roles (not hardcoded IPs).

    Admins may read (F-077); mutations stay superadmin-only.
    """
    _ = principal
    if not config.SWG_APPLIANCE_MODE:
        # Still answer from runtime env when the box is appliance-shaped via SWG_*_IP.
        view = overlay_isolation_role_addrs(_view_from_runtime_env())
        if view.source == "none":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="appliance network API requires SWG_APPLIANCE_MODE=1",
            )
        return view
    return await _isolation_view()


@router.get("/admin/network/client-gateway")
async def client_gateway_get(
    principal: Identity = Depends(require_role("superadmin")),
) -> ClientGatewayResponse:
    """Read operator-published client proxy endpoint from Redis."""
    await _sync_client_gateway_on_get(principal)
    base = await _read_client_gateway()
    return await _enrich_client_gateway_response(base)


@router.get("/admin/classify/test-canary")
async def admin_classify_test_canary(
    principal: Identity = Depends(require_role("superadmin")),
):
    """First-run wizard connection check — fixed allow; not a real site test (F-105)."""
    _ = principal
    return {
        "status": "ok",
        "verdict": "allow",
        "score": 0.0,
        "reason": "internal_canary",
        "channel": "web",
    }


@router.post("/admin/classify/test")
async def admin_classify_test(
    background_tasks: BackgroundTasks,
    body: dict = Body(...),
    principal: Identity = Depends(with_write_limit("policy_editor")),
):
    """Dry-run one URL through real policy (lists/overrides/categories/…); no Activity/cache/coalesce."""
    raw = str((body or {}).get("url") or "").strip()
    if not raw:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="url required")
    if "://" not in raw:
        raw = f"https://{raw}"
    safe_url = sanitize_url_for_logging(raw)
    # Ensure classifier facade is wired (lifespan normally does this).
    try:
        get_classifier_facade()
    except Exception:
        from . import classifier as clf_mod
        from .policy.deps import set_classifier_facade

        set_classifier_facade(clf_mod)
    classify_request = ClassifyRequest(url=raw, method="GET", channel="web")
    decision = await PolicyService.decide(
        url=raw,
        safe_url=safe_url,
        method="GET",
        ja3_hash="",
        user_id=str(getattr(principal, "user_id", "") or "console-test"),
        peer_ip=None,
        identity=principal,
        classify_request=classify_request,
        background_tasks=background_tasks,
        _timing=None,
        dry_run=True,
    )
    if decision.outcome == PolicyOutcome.UNKNOWN:
        # Same gate classifier_routes uses: Lite / AI off → default allow; AI on → would be
        # checked by the AI (never call Triton from this dry-run).
        if config.SWG_ML_DISABLED:
            return {
                "verdict": "allow",
                "decided_by": "default_allow",
                "ai_used": False,
                "reason": "not_on_any_list",
                "status": "ok",
            }
        return {
            "verdict": "would_be_checked_by_ai",
            "decided_by": "would_be_checked_by_ai",
            "ai_used": False,
            "reason": "would_be_checked_by_ai",
            "status": "ok",
        }
    resp = decision.response if isinstance(decision.response, dict) else {}
    verdict = str(resp.get("verdict") or decision.outcome.value or "").lower()
    decided_by = str(resp.get("decided_by") or decision.hit_type or "")
    if decided_by == "blocklist":
        decided_by = "block_list"
    ai_used = bool(resp.get("ai_used", decided_by in ("ai", "cache_allow", "cache_block", "cache_warn")))
    return {
        "verdict": verdict or "allow",
        "decided_by": decided_by or "default_allow",
        "ai_used": ai_used,
        "reason": resp.get("reason"),
        "score": resp.get("score"),
        "status": "ok",
    }


@router.put("/admin/network/client-gateway")
async def client_gateway_put(
    req: ClientGatewayPutRequest,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Persist client gateway profile to Redis (PAC/GPO generation uses these fields)."""
    try:
        now = await _persist_client_gateway(req, principal)
    except RedisError as exc:
        logger.exception("Client gateway PUT failed (Redis): %s", exc)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Redis unavailable") from exc

    payload = req.model_dump(mode="json")
    return {
        "status": "saved",
        **payload,
        "updated_at": now,
    }
