"""Host-side node facts for Health (W4-OBS D05 / C03).

Disk encryption and clock sync are read on the host. Image counts come from the
edition's preloaded-images manifest plus ``docker image inspect`` (best-effort).
Unreadable facts stay ``not_known``.
"""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DISK_ENCRYPTION_JSON = Path("/var/lib/amastan/disk-encryption.json")
IMAGES_MANIFEST = Path("/var/lib/amastan/preloaded-images-manifest.json")


def read_disk_encryption(*, path: Path | None = None) -> dict[str, Any]:
    p = path if path is not None else DISK_ENCRYPTION_JSON
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {"state": "not_known", "detail": None}
    if not isinstance(data, dict):
        return {"state": "not_known", "detail": None}
    steps = data.get("steps") if isinstance(data.get("steps"), dict) else {}
    finalize = steps.get("finalize") if isinstance(steps, dict) else None
    setup_done = bool(data.get("setup_done"))
    unlock = str(data.get("unlock_method") or "").strip() or None
    if setup_done or finalize:
        return {"state": "on", "detail": unlock}
    # File present but enrolment incomplete — still a readable "off" fact, not unknown.
    if data.get("version") is not None or steps:
        return {"state": "off", "detail": unlock or "pending"}
    return {"state": "not_known", "detail": None}


def read_clock_sync() -> dict[str, Any]:
    try:
        proc = subprocess.run(
            ["timedatectl", "show", "-p", "NTPSynchronized", "-p", "NTP", "--value"],
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"synchronised": None, "source": None, "state": "not_known"}
    if proc.returncode != 0:
        return {"synchronised": None, "source": None, "state": "not_known"}
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    # timedatectl --value with two -p prints one value per line (NTPSynchronized then NTP).
    sync_raw = lines[0].lower() if lines else ""
    ntp_raw = lines[1].lower() if len(lines) > 1 else ""
    if sync_raw not in ("yes", "no"):
        return {"synchronised": None, "source": None, "state": "not_known"}
    source = "NTP" if ntp_raw == "yes" else ("local" if sync_raw == "yes" else None)
    return {
        "synchronised": sync_raw == "yes",
        "source": source,
        "state": "known",
    }


def read_images_loaded(*, manifest_path: Path | None = None) -> dict[str, Any]:
    p = manifest_path if manifest_path is not None else IMAGES_MANIFEST
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {"images_loaded": None, "images_total": None, "state": "not_known"}
    rows = doc.get("images") if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        return {"images_loaded": None, "images_total": None, "state": "not_known"}
    total = len(rows)
    loaded = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        ref = str(row.get("image") or row.get("ref") or "").strip()
        if not ref:
            continue
        present = _docker_image_present(ref)
        if present is None:
            # Docker unreadable — never report a dishonest "0 of m".
            return {"images_loaded": None, "images_total": None, "state": "not_known"}
        if present:
            loaded += 1
    return {"images_loaded": loaded, "images_total": total, "state": "known"}


def _docker_image_present(ref: str) -> bool | None:
    """True if present, False if clearly absent, None if docker could not be read."""
    try:
        proc = subprocess.run(
            ["docker", "image", "inspect", ref],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode == 0:
        return True
    err = f"{proc.stderr or ''}{proc.stdout or ''}".lower()
    # A completed inspect that names a missing image is a real check.
    if "no such object" in err or "no such image" in err:
        return False
    # Any other non-zero rc (daemon down, permission, …) is a read failure.
    return None


def collect_node_facts() -> dict[str, Any]:
    return {
        "disk_encryption": read_disk_encryption(),
        "clock_sync": read_clock_sync(),
        "images": read_images_loaded(),
        "product_version_file": _product_version_from_release_env(),
    }


def _product_version_from_release_env() -> str | None:
    path = Path("/etc/amastan/release.env")  # W9-SEC1 R2: fixed (no AMASTAN_RELEASE_ENV from the environment)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("AMASTAN_PRODUCT_IMAGE_TAG="):
            val = line.split("=", 1)[1].strip().strip("'\"")
            return val or None
    return None
