"""Admin API: global SNI bypass set and Envoy dynamic listener YAML."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path

import httpx
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from redis.exceptions import RedisError
from fastapi import APIRouter, Query, Body, Depends, HTTPException, status

from . import config, database, proxy_dest_guard
from .audit_chain import write_audit_entry
from .auth import Identity, require_role
from .edge_policy.envoy_reload import trigger_envoy_policy_reload
from .models import DomainRequest
from .policy.set_pagination import paginate_redis_set

_SNI_PAGE_SIZES = frozenset({50, 100, 500, 1000})

logger = logging.getLogger(__name__)

router = APIRouter()

SNI_BYPASS_REDIS_KEY = "swg:sni_bypass"  # legacy global key (unused)
INTRANET_ALLOWLIST_KEY = proxy_dest_guard.INTRANET_ALLOWLIST_REDIS_KEY
# F-001: resolvers + appliance addresses for the listener guard, written by the host renderer
# (scripts/runtime/render-envoy-configs.py) into config/dynamic, mounted here in every sidecar.
PROXY_GUARD_FILE = proxy_dest_guard.SIDECAR_GUARD_FILE


def _sni_bypass_key(tenant_id: str) -> str:
    """Per-tenant SNI bypass Redis set key."""
    tid = (tenant_id or "global").strip() or "global"
    return f"swg:sni_bypass:{tid}"


def _tenant(principal: Identity) -> str:
    """Normalize the JWT tenant id for audit entries (defaults to ``global``)."""
    return (principal.tenant_id or "global").strip() or "global"


async def _audit(principal: Identity, action: str, details: dict) -> None:
    """Append a tamper-evident audit row for a network configuration change."""
    await write_audit_entry(
        database.admin_audit_collection,
        database.admin_audit_meta_collection,
        {
            "user_id": principal.user_id,
            "tenant_id": _tenant(principal),
            "action": action,
            "details": details,
        },
    )


def _edge_policy_wasm_config_json() -> str:
    """JSON blob for Envoy Wasm filter inline config (listeners.yaml).

    W2-PF20 r2 / N8: do not embed ``policy_bundle``. A restarted Envoy must start with L1
    unloaded until ``/edge-policy/bundle`` (≤ 5 s); an embedded list can be as old as the
    last structural write (~12 min via JWT renewal) and would Allow from a removed entry.
    """
    from .wasm_yaml_compact import compact_wasm_payload_for_envoy_yaml

    wasm_cfg = Path(config.EDGE_POLICY_DIR) / "wasm_plugin_config.json"
    if wasm_cfg.is_file():
        try:
            payload = json.loads(wasm_cfg.read_text(encoding="utf-8"))
            compact = compact_wasm_payload_for_envoy_yaml(payload)
            compact.pop("policy_bundle", None)
            return json.dumps(compact, separators=(",", ":"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Could not read %s for listener render: %s", wasm_cfg, exc)
    return json.dumps(
        {
            "policy_dir": config.EDGE_POLICY_DIR,
            "shadow": config.EDGE_POLICY_SHADOW,
            "enforce": config.EDGE_POLICY_ENFORCE,
        },
        separators=(",", ":"),
    )


def _render_listeners_yaml(domains: list[str]) -> str:
    """Render Envoy dynamic listeners YAML (Wasm on all SNI; no original_dst bypass).

    Raises ``proxy_dest_guard.ProxyDestGuardError`` when proxy-dns.json is missing or invalid, or when
    the render holds a dynamic forward proxy cluster without the egress mark: a listener without the
    internal-destination guard is never rendered.
    """
    if domains:
        logger.warning(
            "SNI bypass set has %s entries but Envoy bypass chain is disabled; "
            "all TLS hostnames use Wasm inspection",
            len(domains),
        )
    guard = proxy_dest_guard.load_guard_file(PROXY_GUARD_FILE)
    template_dir = Path(__file__).resolve().parent / "templates"
    # Envoy YAML only (not HTML); autoescape would corrupt listener config.
    env = Environment(  # nosec B701
        loader=FileSystemLoader(str(template_dir)), autoescape=False, undefined=StrictUndefined
    )
    tpl = env.get_template("listeners.yaml.j2")
    text = tpl.render(
        edge_policy_wasm_config=_edge_policy_wasm_config_json(),
        **proxy_dest_guard.listener_template_vars(guard),
    )
    # W1-F: a dynamic forward proxy cluster here without the egress mark would bypass the netns rules.
    proxy_dest_guard.require_egress_mark(text, source="listeners.yaml")
    return text


def _write_listeners_file_sync(content: str, dest: Path) -> None:
    """Atomically write listeners YAML under cross-process flock."""
    from .edge_policy.listeners_yaml_io import write_text_locked

    write_text_locked(dest, content)


NOT_APPLIED_PREFIX = "Saved, but not applied to Envoy: "


async def _reload_envoy_listeners_yaml(tenant_id: str = "global") -> str | None:
    """Rewrite listeners.yaml from Redis SNI set; best-effort Envoy admin drain.

    Returns None when written (or when LISTENERS_YAML_PATH is unset), else the admin-facing
    "saved but not applied" text: the proxy guard refused the render (F-001, fail closed; the old
    file stays) or the write failed. Routes return it as ``not_applied`` (fix round 3)."""
    r = database.redis_client
    # Union all tenant bypass sets for listener render (tenant-scoped storage)
    domains: list[str] = []
    async for key in r.scan_iter("swg:sni_bypass:*"):
        members = await r.smembers(key)
        domains.extend(members)
    domains = sorted(set(domains))
    try:
        yaml_text = await asyncio.to_thread(_render_listeners_yaml, domains)
    except proxy_dest_guard.ProxyDestGuardError as exc:
        logger.error("refusing to write listeners.yaml without the proxy guard (%s); the old file stays", exc)
        return (f"{NOT_APPLIED_PREFIX}{exc}. The proxy destination guard (F-001) refuses to write "
                "listeners.yaml without it.")
    dest = (config.LISTENERS_YAML_PATH or "").strip()
    if dest:
        path = Path(dest)
        try:
            await asyncio.to_thread(_write_listeners_file_sync, yaml_text, path)
            logger.info("Wrote Envoy listeners YAML to %s (%s bypass domains)", path, len(domains))
        except OSError as exc:
            logger.error("Failed to write listeners.yaml to %s: %s", path, exc)
            return f"{NOT_APPLIED_PREFIX}cannot write {path}: {exc.strerror or exc}"
    else:
        logger.info("LISTENERS_YAML_PATH unset; skipping listeners.yaml write after SNI bypass change")

    await trigger_envoy_policy_reload()


@router.get("/admin/network/sni-bypass")
async def sni_bypass_list(
    principal: Identity = Depends(require_role("admin")),
    page: int = Query(1, ge=1),
    page_size: int = Query(50),
    q: str = Query("", max_length=500),
):
    """List global SNI bypass hostnames stored in Redis (paginated)."""
    if page_size not in _SNI_PAGE_SIZES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"page_size must be one of {sorted(_SNI_PAGE_SIZES)}",
        )
    domains, total, large = await paginate_redis_set(
        database.redis_client, _sni_bypass_key(_tenant(principal)), page=page, page_size=page_size, q=q
    )
    out = {"domains": domains, "total": total, "page": page, "page_size": page_size}
    if large and not (q or "").strip():
        out["hint"] = f"Large SNI bypass set ({total} domains). Use q= to filter."
    return out


@router.post("/admin/network/sni-bypass")
async def sni_bypass_add(
    req: DomainRequest,
    principal: Identity = Depends(require_role("admin")),
):
    """Add a hostname to the global SNI bypass set and reload Envoy listeners."""
    domain = req.domain.lower().strip()
    if not domain:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="domain required")
    await database.redis_client.sadd(_sni_bypass_key(_tenant(principal)), domain)
    await _audit(principal, "sni_bypass_add", {"domain": domain})
    not_applied = None
    try:
        not_applied = await _reload_envoy_listeners_yaml()
    except (OSError, RedisError, httpx.RequestError, ValueError) as exc:
        logger.exception(
            "SNI bypass add: listener reload helper failed (Redis update applied): %s",
            exc,
        )
    out = {"status": "added", "domain": domain}
    if not_applied:
        out["not_applied"] = not_applied  # saved, not on Envoy: the Admin UI shows this text
    return out


@router.delete("/admin/network/sni-bypass")
async def sni_bypass_remove(
    domain: str = Query(..., min_length=1),
    principal: Identity = Depends(require_role("admin")),
):
    """Remove a hostname from the global SNI bypass set and reload Envoy listeners."""
    domain = domain.lower().strip()
    if not domain:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="domain required")
    await database.redis_client.srem(_sni_bypass_key(_tenant(principal)), domain)
    await _audit(principal, "sni_bypass_remove", {"domain": domain})
    not_applied = None
    try:
        not_applied = await _reload_envoy_listeners_yaml()
    except (OSError, RedisError, httpx.RequestError, ValueError) as exc:
        logger.exception(
            "SNI bypass remove: listener reload helper failed (Redis update applied): %s",
            exc,
        )
    out = {"status": "removed", "domain": domain}
    if not_applied:
        out["not_applied"] = not_applied  # saved, not on Envoy: the Admin UI shows this text
    return out


@router.get("/admin/network/connect-ports")
async def connect_ports_get(principal: Identity = Depends(require_role("admin"))):
    """F-084: the ports a CONNECT may use. 443 always; ``ports`` is the admin's extra list (global)."""
    from . import connect_policy

    extra = await connect_policy.load_extra_ports()
    return {"always": list(connect_policy.ALWAYS_PORTS), "ports": sorted(extra)}


@router.put("/admin/network/connect-ports")
async def connect_ports_put(
    body: dict = Body(...),
    principal: Identity = Depends(require_role("admin")),
):
    """Replace the extra CONNECT ports (integers 1-65535). Every other port is refused "port not allowed"."""
    from . import connect_policy

    try:
        ports = connect_policy.validate_ports(body.get("ports") if isinstance(body, dict) else None)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    r = database.redis_client
    await r.delete(connect_policy.PORTS_KEY)
    if ports:
        await r.sadd(connect_policy.PORTS_KEY, *[str(p) for p in ports])
    await _audit(principal, "connect_ports_set", {"ports": ports})
    return {"always": list(connect_policy.ALWAYS_PORTS), "ports": ports}


def _dynamic_guard_dir() -> Path:
    return proxy_dest_guard.dynamic_guard_dir()


def _intranet_allowlist_path() -> Path:
    explicit = (os.getenv("SWG_INTRANET_ALLOWLIST_FILE") or "").strip()
    if explicit:
        return Path(explicit)
    return proxy_dest_guard.SIDECAR_GUARD_FILE.parent / "intranet-allowlist.json"


def _write_intranet_allowlist_file_sync(path: Path, cidrs: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"cidrs": cidrs}, indent=2, sort_keys=True) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(payload, encoding="utf-8")
    tmp.replace(path)
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


def _plane_addresses_for_allowlist() -> list[str]:
    out: list[str] = []
    for key in (proxy_dest_guard.ENV_MGMT, proxy_dest_guard.ENV_DATA):
        raw = (os.getenv(key) or "").strip()
        if raw:
            out.append(raw)
    return out


def _addresses_for_allowlist_disclosure() -> list[str]:
    root = Path(os.environ.get("SWG_APPLIANCE_ROOT", "/opt/amastan"))
    env_files = (root / ".env", root / proxy_dest_guard.LAN_IP_ENV_FILE)
    try:
        raw_allow = proxy_dest_guard.load_intranet_allowlist_file(root)
        docker_subnets: list = []
        try:
            docker_subnets, _ = proxy_dest_guard.require_fresh_docker_networks_snapshot(_dynamic_guard_dir())
        except proxy_dest_guard.ProxyDestGuardError:
            docker_subnets = []
        allowlist = (
            proxy_dest_guard.validate_intranet_allowlist(
                raw_allow,
                source=str(root / proxy_dest_guard.INTRANET_ALLOWLIST_FILE),
                docker_subnets=docker_subnets,
            )
            if raw_allow
            else []
        )
        addrs, _ = proxy_dest_guard.collect_appliance_denied_addresses(
            os.environ,
            env_files,
            intranet_allowlist=allowlist,
        )
        return addrs
    except proxy_dest_guard.ProxyDestGuardError:
        return _plane_addresses_for_allowlist()


def _validate_intranet_payload(cidrs: object) -> list[str]:
    try:
        docker_subnets, _ = proxy_dest_guard.require_fresh_docker_networks_snapshot(_dynamic_guard_dir())
        return proxy_dest_guard.validate_intranet_allowlist(
            cidrs if isinstance(cidrs, list) else [],
            source="PUT /admin/network/intranet-cidrs",
            appliance_addresses=_plane_addresses_for_allowlist(),
            docker_subnets=docker_subnets,
        )
    except proxy_dest_guard.ProxyDestGuardError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc


def _rendered_intranet_ranges(directory) -> set[str] | None:
    """CIDRs punched at the last proxy start (proxy-dns.json). None when the guard is unreadable."""
    path = directory / "proxy-dns.json"
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    cidrs = data.get("intranet_allowlist") or []
    if not isinstance(cidrs, list):
        return set()
    return {str(c).strip() for c in cidrs if str(c).strip()}


@router.get("/admin/network/intranet-cidrs")
async def intranet_cidrs_get(principal: Identity = Depends(require_role("superadmin"))):
    """Private intranet CIDRs the forward proxy may reach (RFC1918 holes in the F-001 deny list)."""
    _ = principal
    members = sorted(await database.redis_client.smembers(INTRANET_ALLOWLIST_KEY))
    directory = _dynamic_guard_dir()
    subnets, snap_err = proxy_dest_guard.docker_snapshot_subnets_for_status(directory)
    err_msg = str(snap_err) if snap_err else None
    entries = proxy_dest_guard.intranet_allowlist_entries_status(
        members, subnets, snapshot_error=err_msg,
    )
    # F-161: applied means present in the last proxy start's rendered ranges, not only
    # "would apply against today's Docker snapshot".
    rendered = _rendered_intranet_ranges(directory)
    if rendered is not None:
        for entry in entries:
            cidr = entry.get("cidr")
            if entry.get("applied") and cidr not in rendered:
                entry["applied"] = False
                entry["reason"] = (
                    "saved, but not yet applied at the last proxy start; "
                    "restart amastan-stack to re-render static Envoy configs and nft holes"
                )
    return {"cidrs": members, "entries": entries}


@router.put("/admin/network/intranet-cidrs")
async def intranet_cidrs_put(
    body: dict = Body(...),
    principal: Identity = Depends(require_role("superadmin")),
):
    """Replace the intranet allowlist. Rebuild the Envoy static configs (stack restart) to apply nft holes."""
    cidrs = _validate_intranet_payload(body.get("cidrs") if isinstance(body, dict) else None)
    r = database.redis_client
    await r.delete(INTRANET_ALLOWLIST_KEY)
    if cidrs:
        await r.sadd(INTRANET_ALLOWLIST_KEY, *cidrs)
    dest = _intranet_allowlist_path()
    try:
        await asyncio.to_thread(_write_intranet_allowlist_file_sync, dest, cidrs)
    except OSError as exc:
        logger.error("intranet allowlist: cannot write %s: %s", dest, exc)
        raise HTTPException(status_code=500, detail=f"cannot write {dest}") from exc
    deny_addrs = _addresses_for_allowlist_disclosure()
    still_map = proxy_dest_guard.appliance_addresses_still_denied(cidrs, deny_addrs)
    still_flat = proxy_dest_guard.appliance_still_denied_flat(still_map)
    await _audit(
        principal,
        "intranet_allowlist_set",
        {"cidrs": cidrs, "still_denied_in_allowlist": still_map, "still_denied_appliance_addresses": still_flat},
    )
    not_applied = None
    try:
        not_applied = await _reload_envoy_listeners_yaml()
    except (OSError, RedisError, httpx.RequestError, ValueError) as exc:
        logger.exception("intranet allowlist: listener reload failed: %s", exc)
    out: dict = {"cidrs": cidrs}
    if still_map:
        out["still_denied_in_allowlist"] = still_map
        out["still_denied_appliance_addresses"] = still_flat
        out["still_denied_note"] = (
            "These appliance addresses stay refused through the proxy even though their CIDR is "
            "allowlisted (each is denied explicitly as a /32): "
            + ", ".join(still_flat)
        )
    if not_applied:
        out["not_applied"] = not_applied
    out["apply"] = "restart amastan-stack on the appliance to re-render static Envoy configs and nft holes"
    return out
