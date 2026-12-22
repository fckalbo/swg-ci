"""Endpoint agent install bundles (Windows / Linux / macOS) for admin download."""

from __future__ import annotations

import io
import ipaddress
import json
import logging
import os
import re
import zipfile
from pathlib import Path
from typing import Any

from .. import config

logger = logging.getLogger(__name__)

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

# Agent binary names in a Linux package directory (swg-agent, or the legacy SWG-Agent names).
_LINUX_BINARIES = ("swg-agent", "SWG-Agent", "swg-agent-cli", "SWG-Agent-CLI")
_DARWIN_BINARIES = ("swg-agent", "SWG-Agent", "swg-agent-cli", "SWG-Agent-CLI")

# W7-LINUX P1a: the Linux agent is listed and served only once it has passed its proof on a test
# PC and this flag is set on the appliance. Off by default: nothing claims a working Linux agent.
LINUX_RELEASE_FLAG = "SWG_AGENT_LINUX_RELEASED"
LINUX_NOT_RELEASED = (
    "The Linux agent is not available yet: it has not passed its proof on a test PC "
    f"({LINUX_RELEASE_FLAG} is off on this appliance)."
)
# The macOS agent is refused: nothing in it has been made honest or proven.
DARWIN_NOT_SUPPORTED = "The macOS agent is not available yet."


def linux_agent_released() -> bool:
    """True only when ``SWG_AGENT_LINUX_RELEASED`` is set (1 / true / yes)."""
    return (os.getenv(LINUX_RELEASE_FLAG) or "").strip().lower() in ("1", "true", "yes")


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


def _role_address(name: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """``SWG_DATA_IP`` / ``SWG_MGMT_IP`` when a PC can use it: appliance mode only, from
    configuration only (never the request's Host); ``None`` when unset, not a literal IP,
    loopback or unspecified (on a PC, 127.0.0.1 is the PC itself), link-local or multicast."""
    if not config.SWG_APPLIANCE_MODE:
        return None
    raw = str(getattr(config, name, "") or "").strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
        return None
    return ip


def _data_address() -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """``SWG_DATA_IP`` under the ``_role_address`` rules; the PC's own check
    (SWG-Agent-Common.ps1 Test-SWGUsableDataAddress) mirrors it (W6F-INSTALL-R5)."""
    return _role_address("SWG_DATA_IP")


def enroll_server_url() -> str:
    """``http://<SWG_DATA_IP>:8010``, the second argument of ``Enroll-SWG-Agent.bat`` (F-087).

    Empty when the data address is not usable (``_role_address``). IPv6 is bracketed.
    """
    ip = _role_address("SWG_DATA_IP")
    if ip is None:
        return ""
    host = f"[{ip}]" if ip.version == 6 else str(ip)
    return f"http://{host}:{_ENROLL_PUBLIC_PORT}"


# W6F-INSTALL-R4: the appliance file in the Windows download. The installer sets the Windows proxy
# only when the package names the data gateway (SWG-Agent-Common.ps1 Get-SWGApplianceInfo); without
# it the PC gets no proxy until the agent applies proxy_mode=direct from desired state after
# enrolment. Same source as enroll_server_url: SWG_DATA_IP, never the management address.
APPLIANCE_FILE = "appliance.json"
_DATA_GATEWAY_PORT = 80  # HAProxy on the data address (frozen baseline: proxy_mode=direct to data :80)


def appliance_file_bytes() -> bytes | None:
    """``appliance.json`` for the Windows download, or ``None`` without a usable data address."""
    ip = _data_address()
    if ip is None:
        return None
    doc = {
        "data_address": str(ip),
        "data_gateway_port": _DATA_GATEWAY_PORT,
        "enroll_server_url": enroll_server_url(),
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("ascii")


# W7-LINUX L7: the Linux agent's pin file names the appliance's roles. The agent refuses to enrol
# on anything but http://<data_address>:8010 and names the management address when it is given
# instead (pilot-connector/internal/linuxagent/enroll_linux.go). Same source and rules as the
# enrolment URL above: SWG_DATA_IP, never the request's Host.
LINUX_ADDRESS_FILE = "appliance-address.json"
LINUX_NO_DATA_ADDRESS = (
    "Cannot build the Linux agent bundle: this appliance's data address is not set (SWG_DATA_IP must be "
    "the data role's own address, not loopback or a name). A Linux PC enrols only on the data address "
    "its bundle names."
)


def linux_appliance_address_bytes() -> bytes:
    """``appliance-address.json`` for the Linux bundle. Raises ``ValueError`` without a data address."""
    data = _role_address("SWG_DATA_IP")
    if data is None:
        raise ValueError(LINUX_NO_DATA_ADDRESS)
    doc: dict[str, Any] = {"version": 1, "data_address": str(data)}
    mgmt = _role_address("SWG_MGMT_IP")
    if mgmt is not None and mgmt != data:
        doc["management_address"] = str(mgmt)
    return (json.dumps(doc, sort_keys=True) + "\n").encode("ascii")


def _appliance_ca_status(os_label: str = "Windows") -> tuple[bool, str]:
    """(usable, refusal text): the bundle must carry this appliance's CA (F-022, W1-E)."""
    try:
        appliance_ca_bytes(os_label)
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
            "message": f"Set {env_name} to the {os_name} agent package directory on the appliance host.",
            "files": [],
            "bytes": 0,
            "os": os_name,
        }
    files, total = _list_files(base)
    names = {f["name"] for f in files}
    has_bin = any(b in names for b in binaries) or (os_name == "linux" and any(_LINUX_DEB_RE.match(n) for n in names))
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
    """Linux bundle availability. ``released`` is the release flag; unreleased, the bundle is not
    available (``reason=not_released``) whatever is on disk. Released, it needs the appliance CA
    like the Windows one (``reason=ca_missing``)."""
    info = _posix_package_info("linux", agent_linux_dir(), "SWG_AGENT_LINUX_DIR", _LINUX_BINARIES)
    info["released"] = linux_agent_released()
    ca_available, ca_message = _appliance_ca_status("Linux")
    info["ca_available"] = ca_available
    if not info["released"]:
        info.update(available=False, reason="not_released", message=LINUX_NOT_RELEASED)
    elif not info["available"]:
        info["reason"] = "no_bundle"
    elif not ca_available:
        info.update(available=False, reason="ca_missing", message=ca_message)
    elif _role_address("SWG_DATA_IP") is None:
        info.update(available=False, reason="no_data_address", message=LINUX_NO_DATA_ADDRESS)
    else:
        info["reason"] = ""
    return info


def agent_darwin_info() -> dict[str, Any]:
    """The macOS agent is refused (``reason=not_supported``), whatever is on disk."""
    info = _posix_package_info("darwin", agent_darwin_dir(), "SWG_AGENT_DARWIN_DIR", _DARWIN_BINARIES)
    info.update(available=False, released=False, reason="not_supported", message=DARWIN_NOT_SUPPORTED)
    info.pop("download_filename", None)
    return info


def agent_packages_summary() -> dict[str, Any]:
    return {
        "windows": agent_package_info(),
        "linux": agent_linux_info(),
        "darwin": agent_darwin_info(),
    }


def _zip_dir(
    base: Path, filename: str, replace: dict[str, bytes] | None = None, omit: frozenset[str] = frozenset()
) -> tuple[bytes, str]:
    """Zip all files under ``base``, preserving relative paths (e.g. ``native/fanotifyd``).

    ``replace`` maps an archive name to the bytes shipped instead of the file on disk; a name
    with no file on disk is added. A name in ``omit`` is never shipped from disk.
    """
    replace = dict(replace or {})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(base.rglob("*")):
            if path.is_file():
                arcname = str(path.relative_to(base))
                if arcname in omit and arcname not in replace:
                    continue
                if arcname in replace:
                    zf.writestr(arcname, replace.pop(arcname))
                else:
                    zf.write(path, arcname=arcname)
        for arcname, data in sorted(replace.items()):
            zf.writestr(arcname, data)
    buf.seek(0)
    return buf.read(), filename


def appliance_ca_bytes(os_label: str = "Windows") -> bytes:
    """This appliance's public CA (``SWG_CERTS_DIR/ca.crt``), the issuer of the :8443 certificate.

    F-022: the packaged ``ca.crt`` is whatever the packager left (the repo's lab CA), and the
    agent's :8443 probe trusts only that file. No fallback: without the appliance CA the
    bundle is refused.
    """
    certs_dir = (os.getenv("SWG_CERTS_DIR") or "").strip()
    if not certs_dir:
        raise FileNotFoundError(
            f"Cannot build the {os_label} agent bundle: the appliance CA is not configured "
            "(SWG_CERTS_DIR unset). The bundle must carry this appliance's CA so new PCs "
            "trust the :8443 control plane."
        )
    path = Path(certs_dir) / "ca.crt"
    if not path.is_file():
        raise FileNotFoundError(
            f"Cannot build the {os_label} agent bundle: the appliance CA {path} is missing. "
            "Run the stack prepare step that issues the appliance TLS material, then retry."
        )
    raw = path.read_bytes()
    try:
        from cryptography import x509

        x509.load_pem_x509_certificate(raw)
    except Exception as exc:
        raise ValueError(
            f"Cannot build the {os_label} agent bundle: the appliance CA {path} is not a PEM certificate."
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
        files[BOX_KEY_FILE] = _checked_box_key(box_public_pem, "Windows")
    # The appliance file is this appliance's answer, never one left in the package directory.
    appliance = appliance_file_bytes()
    if appliance is not None:
        files[APPLIANCE_FILE] = appliance
    return _zip_dir(
        base, str(info.get("download_filename") or "SWG-Agent-Windows.zip"), files, omit=frozenset({APPLIANCE_FILE})
    )


def _checked_box_key(box_public_pem: bytes, os_label: str) -> bytes:
    """The box key as shipped in a bundle: a PEM Ed25519 public key, or the build is refused."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    try:
        ok = isinstance(load_pem_public_key(box_public_pem), Ed25519PublicKey)
    except Exception:
        ok = False
    if not ok:
        raise ValueError(f"Cannot build the {os_label} agent bundle: the appliance key is not an Ed25519 public key.")
    return box_public_pem


# W7-LINUX L7: the generic agent packages in SWG_AGENT_LINUX_DIR (build-deb.sh names them so).
_LINUX_DEB_RE = re.compile(r"^amastan-agent_(\d+(?:\.\d+){0,3})_(amd64|arm64)\.deb$")
LINUX_PACKAGE = "amastan-agent"
PER_APPLIANCE_DIR = "per-appliance"


def linux_agent_debs(base: Path | None) -> list[tuple[tuple[int, ...], str, str, Path]]:
    """(version key, version, arch, path) of each generic agent ``.deb`` in ``base``, newest first.

    A file counts only when its own control fields are the ones its name says (Package
    amastan-agent, same Version and Architecture). A package that already carries a pin is
    refused later, by ``debpack.add_bundle``.
    """
    from .debpack import read_control

    out: list[tuple[tuple[int, ...], str, str, Path]] = []
    if base is None:
        return out
    for path in sorted(base.iterdir()):
        m = _LINUX_DEB_RE.match(path.name)
        if not m or not path.is_file():
            continue
        version, arch = m.group(1), m.group(2)
        try:
            raw = path.read_bytes()
            ctrl = read_control(raw)
        except (OSError, ValueError) as exc:
            logger.warning("Linux agent package %s skipped: %s", path.name, exc)
            continue
        if (ctrl.get("Package"), ctrl.get("Version"), ctrl.get("Architecture")) != (LINUX_PACKAGE, version, arch):
            logger.warning(
                "Linux agent package %s skipped: its control says %s %s %s",
                path.name, ctrl.get("Package"), ctrl.get("Version"), ctrl.get("Architecture"),
            )
            continue
        out.append((tuple(int(p) for p in version.split(".")), version, arch, path))
    out.sort(key=lambda t: (t[0], t[2]), reverse=True)
    return out


def linux_pin_files(box_public_pem: bytes | None) -> dict[str, bytes]:
    """The Linux pin file: this appliance's CA, its box key and its addresses. Raises when any is
    missing or bad (the agent cannot enrol without all three)."""
    files = {"ca.crt": appliance_ca_bytes("Linux")}
    if box_public_pem is None:
        raise ValueError("Cannot build the Linux agent bundle: the appliance key is missing.")
    files[BOX_KEY_FILE] = _checked_box_key(box_public_pem, "Linux")
    files[LINUX_ADDRESS_FILE] = linux_appliance_address_bytes()
    return files


def build_linux_agent_zip_bytes(box_public_pem: bytes | None = None) -> tuple[bytes, str]:
    """Return (zip_bytes, filename) for Linux, like the Windows builder (W7-LINUX P1a, L7).

    Refused until the release flag is set. The zip holds the package directory (the generic
    ``amastan-agent_<v>_<arch>.deb`` and its README), the pin file (``ca.crt``: the appliance CA;
    ``BOX_KEY_FILE``: the box key passed in; ``appliance-address.json``: SWG_DATA_IP / SWG_MGMT_IP;
    never the files of those names in the directory) and, for each generic package,
    ``per-appliance/<same name>`` with that pin inside. A missing or bad CA, key or data address
    refuses the build (the agent cannot enrol without all three).
    """
    if not linux_agent_released():
        raise FileNotFoundError(LINUX_NOT_RELEASED)
    info = agent_linux_info()
    base = agent_linux_dir()
    if not info.get("available"):
        if base is not None and info.get("reason") == "ca_missing":
            appliance_ca_bytes("Linux")  # the CA is the reason: raise its own FileNotFoundError / ValueError
        if base is not None and info.get("reason") == "no_data_address":
            raise ValueError(LINUX_NO_DATA_ADDRESS)
        raise FileNotFoundError(str(info.get("message") or "Linux agent package not available"))
    assert base is not None
    from .debpack import add_bundle

    pin = linux_pin_files(box_public_pem)
    files = dict(pin)
    for _key, _version, _arch, path in linux_agent_debs(base):
        try:
            files[f"{PER_APPLIANCE_DIR}/{path.name}"] = add_bundle(path.read_bytes(), pin)
        except ValueError as exc:
            logger.warning("Linux agent package %s not pinned: %s", path.name, exc)
    return _zip_dir(base, str(info.get("download_filename") or "SWG-Agent-Linux.zip"), files)


def build_darwin_agent_zip_bytes() -> tuple[bytes, str]:
    """Always refused: the macOS agent is not available (W7-LINUX P1a)."""
    raise FileNotFoundError(DARWIN_NOT_SUPPORTED)
