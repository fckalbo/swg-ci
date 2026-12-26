"""The Linux agent's self-update source (W7-LINUX L7, parity row 17).

The agent (pilot-connector/internal/engine/software/selfupdate_linux.go) installs the
``amastan-agent`` row of ``software.available`` when it is newer than itself, signed with the box
key it pinned, over the pinned control plane only. This module:

- picks the newest generic ``amastan-agent_<version>_amd64.deb`` in ``SWG_AGENT_LINUX_DIR`` (the
  same folder as the console download; the release flag must be on);
- builds the per-appliance package from it (the pin inside, ``debpack.add_bundle``), so a PC
  installed from the per-appliance package keeps its bundle across updates; the build is
  reproducible and kept under the packages folder;
- offers that row to Linux PCs only (``desired_state`` signs it with every other row);
- serves it on the data TLS listener only (``SIDECAR_PILOT_TLS_PORT``, HAProxy :8443), never on
  the :8010 enrolment listener nor the management port, and only to a Linux PC whose recorded
  architecture is the package's (round 3).

Architecture (round 2): the Linux agent says its GOARCH in the desired-state ack (``arch`` on the
device). Each PC is offered the package of its own architecture only; a PC that has not said it
(or says one with no package) is offered nothing, never a guessed amd64.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, status
from fastapi.responses import FileResponse

from .. import config
from . import agent_package

logger = logging.getLogger(__name__)

SELF_PACKAGE = agent_package.LINUX_PACKAGE
SELF_UPDATE_ARCHES = ("amd64", "arm64")
_VERSION_RE = re.compile(r"^\d+(?:\.\d+){0,3}$")
_SERVED_RE = re.compile(r"^(\d+(?:\.\d+){0,3})_(amd64|arm64)$")

# (generic path, mtime_ns, size, pin digest) -> (version, served path, sha256)
_built: dict[tuple[str, int, int, str], tuple[str, Path, str]] = {}


def package_dir() -> Path:
    from ..browser_catalog.packages import packages_dir

    path = packages_dir() / SELF_PACKAGE
    path.mkdir(parents=True, exist_ok=True)
    return path


def _served_name(version: str, arch: str) -> str:
    return f"{SELF_PACKAGE}_{version}_{arch}.deb"


def package_file(version: str, arch: str) -> Path | None:
    """The per-appliance package already built for ``version`` and ``arch``, or ``None``."""
    if not _VERSION_RE.match(version or "") or arch not in SELF_UPDATE_ARCHES:
        return None
    path = package_dir() / _served_name(version, arch)
    return path if path.is_file() else None


def _write_atomic(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".amastan-agent-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


async def ensure_package(arch: str, version: str | None = None) -> tuple[str, Path, str] | None:
    """(version, path, sha256) of the per-appliance ``arch`` package for ``version`` (newest when
    ``None``).

    ``None`` when the Linux agent is not released, no matching generic package is there, or the
    pin cannot be made (no CA, no box key, no data address): nothing unverifiable is offered.
    """
    if arch not in SELF_UPDATE_ARCHES or not agent_package.linux_agent_released():
        return None
    debs = [d for d in agent_package.linux_agent_debs(agent_package.agent_linux_dir()) if d[2] == arch]
    if version is not None:
        debs = [d for d in debs if d[1] == version]
    if not debs:
        return None
    _key, ver, _arch, generic = debs[0]
    from .software_signing import box_public_key_pem

    try:
        pin = agent_package.linux_pin_files(await box_public_key_pem())
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        logger.info("Linux agent update not offered: %s", exc)
        return None
    digest = hashlib.sha256(b"".join(k.encode() + b"\0" + pin[k] + b"\0" for k in sorted(pin))).hexdigest()
    st = generic.stat()
    cache_key = (str(generic), st.st_mtime_ns, st.st_size, digest)
    hit = _built.get(cache_key)
    if hit is not None and hit[1].is_file():
        return hit
    from .debpack import add_bundle

    try:
        data = add_bundle(generic.read_bytes(), pin)
    except (OSError, ValueError) as exc:
        logger.warning("Linux agent update %s not offered: %s", generic.name, exc)
        return None
    path = package_dir() / _served_name(ver, arch)
    if not path.is_file() or path.read_bytes() != data:
        _write_atomic(path, data)
    built = (ver, path, hashlib.sha256(data).hexdigest())
    _built[cache_key] = built
    return built


def is_linux_device(device_doc: dict[str, Any] | None) -> bool:
    return str((device_doc or {}).get("os") or "").strip().lower().startswith("linux")


async def linux_update_row(device_doc: dict[str, Any] | None) -> dict[str, str] | None:
    """The ``amastan-agent`` row for a Linux PC's ``software.available`` (unsigned: the desired
    state signs it with the other rows, OS-bound form only), or ``None``."""
    if not is_linux_device(device_doc):
        return None
    arch = str((device_doc or {}).get("arch") or "")
    built = await ensure_package(arch)
    if built is None:
        return None
    version, _path, sha = built
    return {
        "id": SELF_PACKAGE,
        "version": version,
        "sha256": sha,
        "url": f"/pilot/packages/{SELF_PACKAGE}/{version}_{arch}",
        # W7 row 14: signed with the OS-bound form only (software_signing.sign_software).
        "os": "linux",
        "format": "deb",
        "arch": arch,
    }


async def serve(request: Request, version: str, device: dict[str, Any]) -> FileResponse:
    """GET /pilot/packages/amastan-agent/{version}_{arch}: data TLS listener only, and only the
    package of the architecture the calling Linux PC's ack recorded (round 3), as offered."""
    port = (request.scope.get("server") or (None, None))[1]
    tls_port = int(getattr(config, "SIDECAR_PILOT_TLS_PORT", 0) or 0)
    if not tls_port or port != tls_port:
        # Never over the :8010 enrolment listener (plain HTTP) nor the management port.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    m = _SERVED_RE.match(version or "")
    if not m:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    from . import store

    doc = await store.get_endpoint(
        device_id=str(device.get("device_id") or ""), tenant_id=str(device.get("tenant_id") or "")
    )
    if not is_linux_device(doc) or str((doc or {}).get("arch") or "") != m.group(2):
        # Not this PC's package: the same answer as an unknown one.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    built = await ensure_package(m.group(2), m.group(1))
    if built is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="package not available")
    _ver, path, _sha = built
    return FileResponse(path, filename=path.name, media_type="application/vnd.debian.binary-package")
