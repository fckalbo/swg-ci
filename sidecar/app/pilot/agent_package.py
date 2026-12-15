"""Endpoint agent install bundles (Windows / Linux / macOS) for admin download."""

from __future__ import annotations

import io
import ipaddress
import os
import zipfile
from pathlib import Path
from typing import Any

from .. import config

# Data-plane enrolment publish ``${SWG_DATA_IP}:8010:8001`` (compose/community/appliance-services.yml,
# docker-compose.lab-appliance.yml). Frozen baseline: enrolment stays plain HTTP on :8010.
_ENROLL_PUBLIC_PORT = 8010

# Image-bake well-known path when Community/full images ship the Windows agent package (F-020).
# Lab compose is different: ``docker-compose.lab-appliance.yml`` sets
# ``SWG_AGENT_WINDOWS_DIR=/var/lib/swg/agent-windows`` (bind-mount of host ``dist/SWG-Agent-Windows``).
# Presence is never inferred from this constant alone: ``agent_package_info`` only reports
# ``available`` when ``SWG_AGENT_WINDOWS_DIR`` points at a directory that holds the required
# files. Lite (no bundle) stays ``reason=no_bundle`` (F-085).
BAKED_WINDOWS_AGENT_DIR = "/opt/amastan/dist/SWG-Agent-Windows"

# Legacy Install-SWG-Agent.bat names (required). SystemsAgent build-all.sh emits
# swg-agent*.exe — ensure-windows-agent-package.sh dual-ships both.
_REQUIRED_WINDOWS = (
    "SWG-Agent.exe",
    "SWG-Agent-Service.exe",
    "SWG-Agent-CLI.exe",
    "Install-SWG-Agent.bat",
    "Setup-SWG-Agent.bat",
    "SWG-Agent-Common.ps1",
    "ca.crt",
)
_SYSTEMS_WINDOWS_ALIASES = (
    "swg-agent.exe",
    "swg-agent-cli.exe",
    "swg-agent-tray.exe",
)

# Flexible names from SystemsAgent build-all.sh (swg-agent) or legacy (SWG-Agent)
_LINUX_BINARIES = ("swg-agent", "SWG-Agent", "swg-agent-cli", "SWG-Agent-CLI")
_DARWIN_BINARIES = ("swg-agent", "SWG-Agent", "swg-agent-cli", "SWG-Agent-CLI")


def _env_dir(name: str) -> Path | None:
    root = (os.getenv(name) or "").strip()
    if not root:
        return None
    path = Path(root).resolve()
    return path if path.is_dir() else None


def agent_windows_dir() -> Path | None:
    """Resolved Windows agent package directory, or ``None``."""
    return _env_dir("SWG_AGENT_WINDOWS_DIR")


def agent_linux_dir() -> Path | None:
    return _env_dir("SWG_AGENT_LINUX_DIR")


def agent_darwin_dir() -> Path | None:
    return _env_dir("SWG_AGENT_DARWIN_DIR")


def _list_files(base: Path) -> tuple[list[dict[str, Any]], int]:
    files: list[dict[str, Any]] = []
    total = 0
    for name in sorted(base.iterdir(), key=lambda p: p.name.lower()):
        if not name.is_file():
            continue
        size = name.stat().st_size
        total += size
        files.append({"name": name.name, "bytes": size})
    return files, total


def _missing_windows(base: Path) -> list[str]:
    return [req for req in _REQUIRED_WINDOWS if not (base / req).is_file()]


def enroll_server_url() -> str:
    """``http://<SWG_DATA_IP>:8010``, the second argument of ``Enroll-SWG-Agent.bat`` (F-087).

    Appliance mode only, from configuration only (never the request's Host). Empty when the
    data address is unset, not a literal IP, loopback or unspecified: on a PC, 127.0.0.1 is
    the PC itself. IPv6 is bracketed.
    """
    if not config.SWG_APPLIANCE_MODE:
        return ""
    raw = str(getattr(config, "SWG_DATA_IP", "") or "").strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return ""
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
        return ""
    host = f"[{ip}]" if ip.version == 6 else str(ip)
    return f"http://{host}:{_ENROLL_PUBLIC_PORT}"


def _appliance_ca_status() -> tuple[bool, str]:
    """(usable, refusal text): the bundle must carry this appliance's CA (F-022, W1-E)."""
    try:
        appliance_ca_bytes()
    except (FileNotFoundError, ValueError) as exc:
        return False, str(exc)
    return True, ""


def agent_package_info() -> dict[str, Any]:
    """Describe on-disk Windows agent bundle availability for the admin UI.

    ``reason`` says why ``available`` is false, so the UI can disable the button with a
    plain-language reason (F-082, F-085): ``no_bundle`` (none on this appliance, e.g. Lite),
    ``bundle_incomplete``, ``ca_missing``; empty when available. ``ca_available`` is reported
    on its own, bundle or not. ``message`` keeps the technical text.
    """
    ca_available, ca_message = _appliance_ca_status()
    enroll_url = enroll_server_url()
    base = agent_windows_dir()
    if base is None:
        return {
            "available": False,
            "reason": "no_bundle",
            "ca_available": ca_available,
            "enroll_server_url": enroll_url,
            "path": (os.getenv("SWG_AGENT_WINDOWS_DIR") or "").strip() or None,
            "message": "Set SWG_AGENT_WINDOWS_DIR to dist/SWG-Agent-Windows on the appliance host.",
            "files": [],
            "bytes": 0,
            "os": "windows",
        }

    files, total = _list_files(base)
    missing = _missing_windows(base)
    names = {f["name"] for f in files}
    systems_aliases = sorted(n for n in _SYSTEMS_WINDOWS_ALIASES if n in names)
    reason = ""
    message = ""
    if missing:
        reason = "bundle_incomplete"
        message = (
            f"Missing required files: {', '.join(missing)}. "
            "Run scripts/appliance/ensure-windows-agent-package.sh "
            "(maps SystemsAgent swg-agent*.exe → SWG-Agent*.exe) or "
            "scripts/pilot/package-swg-agent-windows.sh."
        )
    elif not ca_available:
        # The download ships the appliance CA (F-022); say why it would be refused before the click.
        reason = "ca_missing"
        message = ca_message
    return {
        "available": not reason,
        "reason": reason,
        "ca_available": ca_available,
        "enroll_server_url": enroll_url,
        "path": str(base),
        "message": message,
        "files": files,
        "bytes": total,
        "download_filename": "SWG-Agent-Windows.zip",
        "os": "windows",
        "systemsagent_aliases": systems_aliases,
    }


def _posix_package_info(os_name: str, base: Path | None, env_name: str, binaries: tuple[str, ...]) -> dict[str, Any]:
    if base is None:
        return {
            "available": False,
            "path": (os.getenv(env_name) or "").strip() or None,
            "message": f"Set {env_name} to SystemsAgent dist/SWG-Agent-{os_name} on the appliance host.",
            "files": [],
            "bytes": 0,
            "os": os_name,
        }
    files, total = _list_files(base)
    names = {f["name"] for f in files}
    has_bin = any(b in names for b in binaries)
    return {
        "available": has_bin and total > 0,
        "path": str(base),
        "message": "" if has_bin else f"No agent binary found in {base}",
        "files": files,
        "bytes": total,
        "download_filename": f"SWG-Agent-{os_name.capitalize()}.zip",
        "os": os_name,
    }


def agent_linux_info() -> dict[str, Any]:
    return _posix_package_info("linux", agent_linux_dir(), "SWG_AGENT_LINUX_DIR", _LINUX_BINARIES)


def agent_darwin_info() -> dict[str, Any]:
    return _posix_package_info("darwin", agent_darwin_dir(), "SWG_AGENT_DARWIN_DIR", _DARWIN_BINARIES)


def agent_packages_summary() -> dict[str, Any]:
    return {
        "windows": agent_package_info(),
        "linux": agent_linux_info(),
        "darwin": agent_darwin_info(),
    }


def _zip_dir(base: Path, filename: str, replace: dict[str, bytes] | None = None) -> tuple[bytes, str]:
    """Zip all files under ``base``, preserving relative paths (e.g. ``native/fanotifyd``).

    ``replace`` maps an archive name to the bytes shipped instead of the file on disk; a name
    with no file on disk is added.
    """
    replace = dict(replace or {})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(base.rglob("*")):
            if path.is_file():
                arcname = str(path.relative_to(base))
                if arcname in replace:
                    zf.writestr(arcname, replace.pop(arcname))
                else:
                    zf.write(path, arcname=arcname)
        for arcname, data in sorted(replace.items()):
            zf.writestr(arcname, data)
    buf.seek(0)
    return buf.read(), filename


def appliance_ca_bytes() -> bytes:
    """This appliance's public CA (``SWG_CERTS_DIR/ca.crt``), the issuer of the :8443 certificate.

    F-022: the packaged ``ca.crt`` is whatever the packager left (the repo's lab CA), and the
    agent's :8443 probe trusts only that file. No fallback: without the appliance CA the
    bundle is refused.
    """
    certs_dir = (os.getenv("SWG_CERTS_DIR") or "").strip()
    if not certs_dir:
        raise FileNotFoundError(
            "Cannot build the Windows agent bundle: the appliance CA is not configured "
            "(SWG_CERTS_DIR unset). The bundle must carry this appliance's CA so new PCs "
            "trust the :8443 control plane."
        )
    path = Path(certs_dir) / "ca.crt"
    if not path.is_file():
        raise FileNotFoundError(
            f"Cannot build the Windows agent bundle: the appliance CA {path} is missing. "
            "Run the stack prepare step that issues the appliance TLS material, then retry."
        )
    raw = path.read_bytes()
    try:
        from cryptography import x509

        x509.load_pem_x509_certificate(raw)
    except Exception as exc:
        raise ValueError(
            f"Cannot build the Windows agent bundle: the appliance CA {path} is not a PEM certificate."
        ) from exc
    return raw


# The appliance box public key in the bundle; the agent pins it at enrolment (F-002). Same name
# as software_signing.BUNDLE_BOX_KEY_FILE and pilot-connector/internal/pin BundleBoxKeyFile.
BOX_KEY_FILE = "box-public-key.pem"


def build_agent_zip_bytes(box_public_pem: bytes | None = None) -> tuple[bytes, str]:
    """Return (zip_bytes, filename) for Windows. Raises when unavailable.

    ``ca.crt`` in the zip is the appliance CA, never the packaged one (F-022).
    ``box_public_pem`` (PEM SubjectPublicKeyInfo of the box key) is shipped as ``BOX_KEY_FILE``,
    never a file of that name left in the package directory. The download route passes it; a
    current agent refuses to enrol from a bundle without it.
    """
    info = agent_package_info()
    base = agent_windows_dir()
    if not info.get("available"):
        if base is not None and not _missing_windows(base):
            appliance_ca_bytes()  # the CA is the reason: raise its own FileNotFoundError / ValueError
        raise FileNotFoundError(str(info.get("message") or "Windows agent package not available"))
    assert base is not None
    ca = appliance_ca_bytes()
    files = {"ca.crt": ca}
    if box_public_pem is not None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        try:
            ok = isinstance(load_pem_public_key(box_public_pem), Ed25519PublicKey)
        except Exception:
            ok = False
        if not ok:
            raise ValueError("Cannot build the Windows agent bundle: the appliance key is not an Ed25519 public key.")
        files[BOX_KEY_FILE] = box_public_pem
    return _zip_dir(base, str(info.get("download_filename") or "SWG-Agent-Windows.zip"), files)


def build_linux_agent_zip_bytes() -> tuple[bytes, str]:
    info = agent_linux_info()
    if not info.get("available"):
        raise FileNotFoundError(str(info.get("message") or "Linux agent package not available"))
    base = agent_linux_dir()
    assert base is not None
    return _zip_dir(base, str(info.get("download_filename") or "SWG-Agent-Linux.zip"))


def build_darwin_agent_zip_bytes() -> tuple[bytes, str]:
    info = agent_darwin_info()
    if not info.get("available"):
        raise FileNotFoundError(str(info.get("message") or "macOS agent package not available"))
    base = agent_darwin_dir()
    assert base is not None
    return _zip_dir(base, str(info.get("download_filename") or "SWG-Agent-Darwin.zip"))
