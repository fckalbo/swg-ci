"""Build desired-state software.browsers from the operator deploy target."""

from __future__ import annotations

from typing import Any

from .catalog import CATALOG, get_entry


def _package_row(pkg: dict[str, Any], *, public_base: str = "") -> dict[str, str] | None:
    bid = str(pkg.get("browser_id") or pkg.get("id") or "").strip().lower()
    if not bid:
        return None
    try:
        entry = get_entry(bid)
    except KeyError:
        return None
    if not entry.deployable:
        return None
    if not pkg.get("ready") or not pkg.get("sha256"):
        return None
    version = str(pkg.get("version") or "")
    return {
        "id": bid,
        "version": version,
        "sha256": str(pkg.get("sha256") or ""),
        "url": package_url(bid, version, public_base=public_base),
    }


def software_for_device(
    *,
    deploy: dict[str, Any],
    packages: list[dict[str, Any]],
    device_id: str,
    public_base: str = "",
    extra_ids: list[str] | None = None,
) -> list[dict[str, str]]:
    """Return ready, hash-pinned packages assigned to this device.

    Tenant deploy applies when target is ``all`` or the device is listed.
    ``extra_ids`` is the per-device overlay and always merges (does not
    replace the tenant document).
    """
    wanted: list[str] = []
    target = str(deploy.get("target") or "all")
    device_ids = {str(x) for x in (deploy.get("device_ids") or [])}
    if target == "all" or device_id in device_ids:
        wanted.extend(str(x).strip().lower() for x in (deploy.get("browser_ids") or []))
    for raw in extra_ids or []:
        bid = str(raw).strip().lower()
        if bid and bid not in wanted:
            wanted.append(bid)
    by_id = {str(p.get("browser_id") or ""): p for p in packages}
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for bid in wanted:
        if bid in seen:
            continue
        seen.add(bid)
        row = _package_row(by_id.get(bid) or {"browser_id": bid}, public_base=public_base)
        if row:
            out.append(row)
    return out


def available_software(packages: list[dict[str, Any]], *, public_base: str = "") -> list[dict[str, str]]:
    """Ready, deployable catalog rows the appliance can serve."""
    by_id = {str(p.get("browser_id") or ""): p for p in packages}
    out: list[dict[str, str]] = []
    for entry in CATALOG:
        if not entry.deployable:
            continue
        row = _package_row(by_id.get(entry.id) or {"browser_id": entry.id}, public_base=public_base)
        if row:
            out.append(row)
    return out


def package_url(browser_id: str, version: str, *, public_base: str = "") -> str:
    path = f"/pilot/packages/{browser_id}/{version}"
    base = (public_base or "").rstrip("/")
    return f"{base}{path}" if base else path


async def desired_software(tenant: str, device_id: str, *, public_base: str = "") -> dict[str, Any]:
    from . import store

    deploy = await store.load_deploy(tenant)
    packages = await store.list_packages(tenant)
    overlay = await store.load_device_overlay(tenant, device_id)
    return {
        "browsers": software_for_device(
            deploy=deploy,
            packages=packages,
            device_id=device_id,
            public_base=public_base,
            extra_ids=overlay,
        ),
        "available": available_software(packages, public_base=public_base),
    }
