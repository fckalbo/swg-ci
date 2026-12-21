"""Admin fleet/catalog/packages + agent package download."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from ..auth import Identity, require_role
from ..pilot.routes import get_pilot_device
from ..pilot import store as endpoint_store
from . import packages, store
from .catalog import catalog_public, get_entry
from .deploy import available_software, software_for_device
from .inventory import fleet_summary, normalize_installed
from .reachability import classify_windows_endpoints, sync_unreachable_notification

admin_router = APIRouter(prefix="/admin/browsers", tags=["browsers"])
pilot_router = APIRouter(prefix="/pilot", tags=["pilot-packages"])


class DeployBody(BaseModel):
    browser_ids: list[str] = Field(default_factory=list)
    target: str = "all"
    device_ids: list[str] = Field(default_factory=list)


class DeviceSoftwareBody(BaseModel):
    browser_ids: list[str] = Field(default_factory=list)


class SoftwareRequestBody(BaseModel):
    browser_id: str = Field(..., min_length=1, max_length=32)


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


@admin_router.get("/catalog")
async def browsers_catalog(principal: Identity = Depends(require_role("admin"))) -> dict[str, Any]:
    _ = principal
    return {"items": catalog_public()}


def _serialize_fleet_row(doc: dict[str, Any], *, reachable: bool) -> dict[str, Any]:
    telem = doc.get("telemetry") or {}
    installed = normalize_installed(doc.get("installed_browsers") or telem.get("installed_browsers"))
    hb = doc.get("last_heartbeat")
    return {
        "device_id": doc.get("device_id"),
        "hostname": doc.get("hostname") or "",
        "os": doc.get("os") or telem.get("os") or "",
        "status": doc.get("status") or "",
        "installed_browsers": installed,
        "last_heartbeat": hb.isoformat() if hasattr(hb, "isoformat") else hb,
        "reachable": reachable,
    }


@admin_router.get("/fleet")
async def browsers_fleet(principal: Identity = Depends(require_role("admin"))) -> dict[str, Any]:
    tenant = _tenant(principal)
    raw = await endpoint_store.list_endpoints(tenant_id=tenant, skip=0, limit=500)
    reachable, missing = classify_windows_endpoints(raw)
    items = [_serialize_fleet_row(doc, reachable=True) for doc in reachable]
    items.extend(_serialize_fleet_row(doc, reachable=False) for doc in missing)
    try:
        await sync_unreachable_notification(tenant)
    except Exception:
        pass
    return {
        "catalog": catalog_public(),
        "summary": fleet_summary(items),
        "items": items,
        "enrolled": len(items),
    }


@admin_router.get("/packages")
async def browsers_packages(principal: Identity = Depends(require_role("admin"))) -> dict[str, Any]:
    rows = await store.list_packages(_tenant(principal))
    return {"items": rows, "catalog": catalog_public()}


@admin_router.post("/packages/{browser_id}/fetch")
async def browsers_fetch(
    browser_id: str,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    try:
        rec = await packages.fetch_official(_tenant(principal), browser_id)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Could not fetch the official enterprise installer.",
        ) from exc
    return {"status": "ok", **rec}


@admin_router.post("/packages/{browser_id}/upload")
async def browsers_upload(
    browser_id: str,
    principal: Identity = Depends(require_role("admin")),
    file: UploadFile = File(...),
) -> dict[str, Any]:
    data = await file.read()
    try:
        rec = await packages.save_upload(_tenant(principal), browser_id, file.filename or "upload.msi", data)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    return {"status": "ok", **rec}


@admin_router.get("/deploy")
async def browsers_deploy_get(principal: Identity = Depends(require_role("admin"))) -> dict[str, Any]:
    return await store.load_deploy(_tenant(principal))


@admin_router.post("/deploy")
async def browsers_deploy_post(
    body: DeployBody,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    ids: list[str] = []
    for raw in body.browser_ids:
        try:
            entry = get_entry(raw)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        if not entry.deployable:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="edge is inventory-only",
            )
        pkg = await store.get_package(_tenant(principal), entry.id)
        if not pkg or not pkg.get("ready") or not pkg.get("sha256"):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{entry.id} package is not ready (fetch or upload first)",
            )
        ids.append(entry.id)
    target = (body.target or "all").strip().lower()
    if target not in {"all", "devices"}:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="target must be all or devices")
    return await store.save_deploy(
        _tenant(principal),
        {"browser_ids": ids, "target": target, "device_ids": list(body.device_ids)},
    )


async def _require_ready_browser(tenant: str, raw_id: str) -> str:
    try:
        entry = get_entry(raw_id)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if not entry.deployable:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="edge is inventory-only",
        )
    pkg = await store.get_package(tenant, entry.id)
    if not pkg or not pkg.get("ready") or not pkg.get("sha256"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{entry.id} package is not ready (fetch or upload first)",
        )
    return entry.id


def _iso(raw: Any) -> Any:
    return raw.isoformat() if hasattr(raw, "isoformat") else raw


def _software_status(installed_ver: str, assigned: bool, available: bool) -> str:
    if assigned and installed_ver:
        return "installed"
    if assigned and not installed_ver:
        return "missing"
    if installed_ver and available:
        return "installed"
    if available:
        return "available"
    if installed_ver:
        return "installed"
    return "unavailable"


async def _device_software_payload(tenant: str, device_id: str) -> dict[str, Any]:
    doc = await endpoint_store.get_endpoint(device_id=device_id, tenant_id=tenant)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint not found")
    telem = doc.get("telemetry") or {}
    installed = normalize_installed(doc.get("installed_browsers") or telem.get("installed_browsers"))
    installed_by = {row["id"]: row.get("version") or "" for row in installed}
    packages = await store.list_packages(tenant)
    overlay = await store.load_device_overlay(tenant, device_id)
    deploy = await store.load_deploy(tenant)
    assigned = software_for_device(
        deploy=deploy,
        packages=packages,
        device_id=device_id,
        extra_ids=overlay,
    )
    available = available_software(packages)
    assigned_ids = {row["id"] for row in assigned}
    available_by = {row["id"]: row for row in available}
    reachable_rows, _missing = classify_windows_endpoints([doc])
    catalog_by = {str(item["id"]): item for item in catalog_public()}
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for bid in list(assigned_ids) + list(available_by) + list(installed_by):
        if bid in seen:
            continue
        seen.add(bid)
        avail = available_by.get(bid)
        items.append(
            {
                "id": bid,
                "label": (catalog_by.get(bid) or {}).get("label") or bid,
                "assigned": bid in assigned_ids,
                "available": bool(avail),
                "installed": bid in installed_by,
                "installed_version": installed_by.get(bid) or "",
                "available_version": (avail or {}).get("version") or "",
                "status": _software_status(installed_by.get(bid) or "", bid in assigned_ids, bool(avail)),
            }
        )
    hb = doc.get("last_heartbeat")
    return {
        "device_id": device_id,
        "hostname": doc.get("hostname") or "",
        "os": doc.get("os") or telem.get("os") or "",
        "status": doc.get("status") or "",
        "last_heartbeat": _iso(hb),
        "reachable": bool(reachable_rows),
        "installed": installed,
        "available": available,
        "assigned": assigned,
        "items": items,
    }


@admin_router.get("/devices/{device_id}/software")
async def device_software_get(
    device_id: str,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    return await _device_software_payload(_tenant(principal), device_id)


@admin_router.put("/devices/{device_id}/software")
async def device_software_put(
    device_id: str,
    body: DeviceSoftwareBody,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    tenant = _tenant(principal)
    doc = await endpoint_store.get_endpoint(device_id=device_id, tenant_id=tenant)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint not found")
    ids: list[str] = []
    for raw in body.browser_ids:
        ids.append(await _require_ready_browser(tenant, raw))
    await store.save_device_overlay(tenant, device_id, ids)
    return await _device_software_payload(tenant, device_id)


@pilot_router.post("/software/request")
async def pilot_software_request(
    body: SoftwareRequestBody,
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, Any]:
    bid = await _require_ready_browser(device["tenant_id"], body.browser_id)
    ids = await store.add_device_browser(device["tenant_id"], device["device_id"], bid)
    return {"status": "ok", "device_id": device["device_id"], "browser_ids": ids}


@pilot_router.get("/packages/{browser_id}/{version}")
async def pilot_package_download(
    browser_id: str,
    version: str,
    request: Request,
    device: dict[str, Any] = Depends(get_pilot_device),
):
    if browser_id == "amastan-agent":
        # W7-LINUX L7: the Linux agent's own signed update, on the data TLS listener (:8443) only,
        # for the calling PC's recorded architecture only.
        from ..pilot import agent_update

        return await agent_update.serve(request, version, device)
    try:
        get_entry(browser_id)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    path = packages.resolve_file(browser_id, version)
    if path is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="package not cached")
    return FileResponse(path, filename=path.name, media_type="application/octet-stream")
