"""Fetch/upload enterprise MSI packages; hash before they are marked ready."""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from .. import config
from . import store
from .catalog import get_entry

logger = logging.getLogger(__name__)

_SAFE_VER = re.compile(r"[^A-Za-z0-9._-]+")


def packages_dir() -> Path:
    raw = (getattr(config, "BROWSER_PACKAGES_DIR", "") or "").strip()
    path = Path(raw) if raw else Path("/var/lib/swg/browser-packages")
    path.mkdir(parents=True, exist_ok=True)
    return path


def sanitize_version(raw: str) -> str:
    cleaned = _SAFE_VER.sub("-", (raw or "").strip())[:64]
    # No ".." runs and no leading dot: the result is part of a file name under the packages dir.
    cleaned = re.sub(r"\.{2,}", "-", cleaned).lstrip(".").strip("-")
    return cleaned or datetime.now(timezone.utc).strftime("fetched-%Y%m%d")


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def package_path(browser_id: str, version: str) -> Path:
    return packages_dir() / browser_id / f"{sanitize_version(version)}.msi"


def max_bytes() -> int:
    return int(getattr(config, "BROWSER_PACKAGE_MAX_BYTES", 400_000_000) or 400_000_000)


async def fetch_official(tenant: str, browser_id: str) -> dict:
    entry = get_entry(browser_id)
    if entry.upload_only or not entry.official_url:
        raise ValueError("this browser is upload-only")
    import httpx

    version = sanitize_version(datetime.now(timezone.utc).strftime("fetched-%Y%m%dT%H%M%SZ"))
    dest = package_path(entry.id, version)
    dest.parent.mkdir(parents=True, exist_ok=True)
    limit = max_bytes()
    async with httpx.AsyncClient(follow_redirects=True, timeout=110.0) as client:
        async with client.stream("GET", entry.official_url) as resp:
            if resp.status_code >= 400:
                raise RuntimeError(f"vendor fetch HTTP {resp.status_code}")
            written = 0
            with dest.open("wb") as fh:
                async for chunk in resp.aiter_bytes(1024 * 64):
                    written += len(chunk)
                    if written > limit:
                        dest.unlink(missing_ok=True)
                        raise ValueError("package exceeds size limit")
                    fh.write(chunk)
    sha = file_sha256(dest)
    rec = {
        "browser_id": entry.id,
        "version": version,
        "sha256": sha,
        "size": dest.stat().st_size,
        "filename": dest.name,
        "source": "fetch",
        "ready": True,
        "fetched_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    return await store.upsert_package(tenant, rec)


async def save_upload(tenant: str, browser_id: str, filename: str, data: bytes) -> dict:
    entry = get_entry(browser_id)
    if not entry.deployable:
        raise ValueError("edge is inventory-only")
    if not (filename or "").lower().endswith(".msi"):
        raise ValueError("upload must be an MSI")
    if len(data) > max_bytes():
        raise ValueError("package exceeds size limit")
    if not data:
        raise ValueError("empty upload")
    version = sanitize_version(Path(filename or "upload").stem or "upload")
    dest = package_path(entry.id, version)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    sha = file_sha256(dest)
    rec = {
        "browser_id": entry.id,
        "version": version,
        "sha256": sha,
        "size": dest.stat().st_size,
        "filename": dest.name,
        "source": "upload",
        "ready": True,
        "fetched_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    return await store.upsert_package(tenant, rec)


def resolve_file(browser_id: str, version: str) -> Path | None:
    path = package_path(browser_id, version)
    return path if path.is_file() else None
