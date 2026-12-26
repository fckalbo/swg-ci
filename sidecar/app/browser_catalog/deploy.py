"""Build desired-state software.browsers from the operator deploy target.

W7 row 14: a package is one installer format for one OS (``msi`` for Windows, ``deb`` for Linux,
amd64). Each PC is offered only the rows of its own platform, and each row says it (``os``,
``format``, ``arch``) so the signature binds it (pilot/software_signing.py).
"""

from __future__ import annotations

from typing import Any

from .catalog import CATALOG, get_entry

WINDOWS = "windows"
LINUX = "linux"
FORMAT_BY_OS = {WINDOWS: "msi", LINUX: "deb"}
DEB_ARCHES = ("amd64",)


def package_format(pkg: dict[str, Any]) -> str:
    """A record from before W7 row 14 has no format: it is the Windows installer."""
    return str(pkg.get("format") or "msi").strip().lower()


def package_arch(pkg: dict[str, Any]) -> str:
    return str(pkg.get("arch") or "amd64").strip().lower()


def device_platform(device_doc: dict[str, Any] | None) -> tuple[str, str] | None:
    """(os, arch) whose rows a PC is offered, or ``None`` (an OS with no catalogue).

    A record that names no OS is a Windows PC (agents before the OS field). A Linux PC is offered
    the packages of the architecture its ack recorded, never a guessed one.
    """
    doc = device_doc or {}
    raw = str(doc.get("os") or (doc.get("telemetry") or {}).get("os") or "").strip().lower()
    if not raw or raw.startswith("windows"):
        return WINDOWS, "amd64"
    if raw.startswith("linux"):
        arch = str(doc.get("arch") or "").strip().lower()
        return (LINUX, arch) if arch in DEB_ARCHES else None
    return None


def _by_id(packages: list[dict[str, Any]], os_name: str, arch: str) -> dict[str, dict[str, Any]]:
    """The packages of one platform, by browser id (never another format's record)."""
    fmt = FORMAT_BY_OS[os_name]
    out: dict[str, dict[str, Any]] = {}
    for p in packages:
        if package_format(p) != fmt or (fmt == "deb" and package_arch(p) != arch):
            continue
        out[str(p.get("browser_id") or "")] = p
    return out


def _package_row(
    pkg: dict[str, Any], *, public_base: str = "", os_name: str = WINDOWS, arch: str = "amd64"
) -> dict[str, str] | None:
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
    fmt = FORMAT_BY_OS[os_name]
    if fmt == "msi" and version.lower().endswith(".deb"):
        return None  # its URL would be the .deb route's path (review P3); upload refuses it now
    return {
        "id": bid,
        "version": version,
        "sha256": str(pkg.get("sha256") or ""),
        "url": package_url(bid, version, public_base=public_base, fmt=fmt),
        "os": os_name,
        "format": fmt,
        "arch": arch,
    }


def software_for_device(
    *,
    deploy: dict[str, Any],
    packages: list[dict[str, Any]],
    device_id: str,
    public_base: str = "",
    extra_ids: list[str] | None = None,
    os_name: str = WINDOWS,
    arch: str = "amd64",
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
    by_id = _by_id(packages, os_name, arch)
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for bid in wanted:
        if bid in seen:
            continue
        seen.add(bid)
        row = _package_row(by_id.get(bid) or {"browser_id": bid}, public_base=public_base, os_name=os_name, arch=arch)
        if row:
            out.append(row)
    return out


def available_software(
    packages: list[dict[str, Any]], *, public_base: str = "", os_name: str = WINDOWS, arch: str = "amd64"
) -> list[dict[str, str]]:
    """Ready, deployable catalog rows the appliance can serve to one platform."""
    by_id = _by_id(packages, os_name, arch)
    out: list[dict[str, str]] = []
    for entry in CATALOG:
        if not entry.deployable:
            continue
        row = _package_row(
            by_id.get(entry.id) or {"browser_id": entry.id}, public_base=public_base, os_name=os_name, arch=arch
        )
        if row:
            out.append(row)
    return out


def package_url(browser_id: str, version: str, *, public_base: str = "", fmt: str = "msi") -> str:
    # A .deb names its format in the path (the Linux agent's second check, deb_linux.go namesADeb);
    # the .msi URL keeps its pre-W7 form, byte for byte (it is inside the v1/v2 signatures).
    path = f"/pilot/packages/{browser_id}/{version}" + (".deb" if fmt == "deb" else "")
    base = (public_base or "").rstrip("/")
    return f"{base}{path}" if base else path


async def desired_software(
    tenant: str, device_id: str, *, public_base: str = "", os_name: str = WINDOWS, arch: str = "amd64"
) -> dict[str, Any]:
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
            os_name=os_name,
            arch=arch,
        ),
        "available": available_software(packages, public_base=public_base, os_name=os_name, arch=arch),
    }
