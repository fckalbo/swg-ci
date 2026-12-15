"""Per-session browser start URL via managed policies (no shell, no NEKO_WEBSITE)."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .shared_volume_file import (
    apply_shared_volume_file_metadata,
    finalize_shared_volume_file,
    parent_is_setgid_volume,
)

logger = logging.getLogger(__name__)

DIGEST_RE = re.compile(r"@sha256:([a-f0-9]{64})$", re.IGNORECASE)
BASE_POLICY_FILE = "base-policy.json"
SESSIONS_SUBDIR = "sessions"

# Pinned Neko image paths (m1k1o/neko apps/*/Dockerfile).
FIREFOX_POLICY_CONTAINER = "/usr/lib/firefox/distribution/policies.json"
BRAVE_POLICY_CONTAINER = "/etc/brave/policies/managed/policies.json"
CHROME_POLICY_CONTAINER = "/etc/opt/chrome/policies/managed/policies.json"

_IMAGE_POLICY: dict[str, tuple[str, bool]] = {
    "firefox": (FIREFOX_POLICY_CONTAINER, True),
    "tor-browser": (FIREFOX_POLICY_CONTAINER, True),
    "brave": (BRAVE_POLICY_CONTAINER, False),
    "chrome": (CHROME_POLICY_CONTAINER, False),
}


def image_policy_container_path(image_id: str) -> str | None:
    iid = (image_id or "").strip().lower()
    entry = _IMAGE_POLICY.get(iid)
    return entry[0] if entry else None


class ImageFileReader(Protocol):
    def __call__(self, image_ref: str, path_in_image: str) -> bytes | None: ...


@dataclass(frozen=True)
class PolicyBind:
    host_path: Path
    container_path: str


def digest_from_ref(image_ref: str) -> str | None:
    m = DIGEST_RE.search((image_ref or "").strip())
    return m.group(1).lower() if m else None


def ensure_overlay_dirs(cache_root: Path) -> None:
    cache_root.mkdir(parents=True, exist_ok=True)
    cache_root.chmod(0o700)


def base_policy_path(cache_root: Path, digest: str, image_id: str) -> Path:
    return cache_root / digest / image_id / BASE_POLICY_FILE


def session_overlay_path(cache_root: Path, digest: str, image_id: str, session_id: str) -> Path:
    if re.match(r"^gbl_[a-f0-9]{8,32}$", session_id):
        name = f"{session_id}.json"
    else:
        name = re.sub(r"[^a-zA-Z0-9._-]+", "_", session_id)[:96] + ".json"
    return cache_root / digest / image_id / SESSIONS_SUBDIR / name


def session_ca_path(cache_root: Path, digest: str, image_id: str, session_id: str) -> Path:
    """Host path for the per-session appliance CA copy (under the state-root overlay tree)."""
    if re.match(r"^gbl_[a-f0-9]{8,32}$", session_id):
        name = f"{session_id}{APPLIANCE_CA_HOST_SUFFIX}"
    else:
        safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", session_id)[:96]
        name = f"{safe}{APPLIANCE_CA_HOST_SUFFIX}"
    return cache_root / digest / image_id / SESSIONS_SUBDIR / name


def legacy_overlay_path(cache_root: Path, digest: str, image_id: str, session_id: str) -> Path:
    """Pre-H4 path (flat under image_id); removed on discard."""
    safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", session_id)[:64]
    return cache_root / digest / image_id / f"{safe}-policies.json"


def _firefox_homepage_policies(url: str) -> dict[str, Any]:
    return {
        "Homepage": {
            "URL": url,
            "Locked": True,
            "StartPage": "homepage",
        }
    }


def _merge_firefox_policy(existing: dict[str, Any], url: str) -> dict[str, Any]:
    out = json.loads(json.dumps(existing))
    policies = out.setdefault("policies", {})
    policies.update(_firefox_homepage_policies(url))
    return out


def _merge_chromium_policy(existing: dict[str, Any], url: str) -> dict[str, Any]:
    out = dict(existing)
    out["HomepageLocation"] = url
    out["RestoreOnStartup"] = 4
    out["RestoreOnStartupURLs"] = [url]
    return out


def merge_start_url_policy(existing: dict[str, Any], url: str, *, firefox_wrap: bool) -> dict[str, Any]:
    if firefox_wrap:
        return _merge_firefox_policy(existing, url)
    return _merge_chromium_policy(existing, url)


# Container path for the appliance CA bind (Firefox Certificates.Install).
APPLIANCE_CA_CONTAINER = "/etc/goblin/appliance-ca.crt"
# Host filename under start-url-overlays/.../sessions/ (must stay under state root).
APPLIANCE_CA_HOST_SUFFIX = "-appliance-ca.crt"
# Session CA + policies.json are bind-mounted into the Neko container and read by
# Firefox as the browser user (~uid 1000), not control (10001). Public/read-only
# material — world-readable is required; do not reuse control-only 0600/0640.
SESSION_BROWSER_FILE_MODE = 0o644


def normalize_data_proxy(data_proxy: str) -> tuple[str, str]:
    """One normalisation: bare IP for iptables, ``ip:80`` for the Firefox Proxy policy.

    Compose/env often set ``GOBLIN_DATA_PROXY_IP`` from ``SWG_DATA_IP`` (IP only). The
    firewall ``-d`` match needs the bare address; Firefox ``HTTPProxy`` needs host:port.
    """
    raw = (data_proxy or "").strip()
    if not raw:
        raise ValueError("data_proxy is required for gateway policy")
    host = raw
    port = "80"
    # IPv4 host:port only (appliance data address is IPv4).
    if raw.count(":") == 1:
        left, _, right = raw.partition(":")
        if left and right.isdigit():
            host, port = left, right
    return host, f"{host}:{port}"


def merge_gateway_proxy_policy(
    existing: dict[str, Any],
    data_proxy: str,
    ca_container_path: str | None = None,
    *,
    install_ca: bool = True,
) -> dict[str, Any]:
    """Lock a manual Firefox proxy through the SWG data address and optionally install the CA."""
    out = json.loads(json.dumps(existing)) if existing else {"policies": {}}
    policies = out.setdefault("policies", {})
    _bare, proxy_host = normalize_data_proxy(data_proxy)
    policies["Proxy"] = {
        "Mode": "manual",
        "Locked": True,
        "HTTPProxy": proxy_host,
        "SSLProxy": proxy_host,
        "FTPProxy": proxy_host,
        "SOCKSProxy": proxy_host,
        "UseHTTPProxyForAllProtocols": True,
        "Passthrough": ["localhost", "127.0.0.1"],
    }
    if install_ca:
        ca = (ca_container_path or APPLIANCE_CA_CONTAINER).strip()
        if ca:
            policies["Certificates"] = {
                "ImportEnterpriseRoots": True,
                "Install": [ca],
            }
    return out


def merge_session_controls_policy(
    existing: dict[str, Any],
    policy: dict[str, Any] | None,
) -> dict[str, Any]:
    """Apply Goblin session controls to Firefox enterprise policies.

    DownloadRestrictions=3 blocks all downloads when download is disallowed.
    Clipboard direction is enforced primarily via Neko (see neko_policy); Firefox
    has no directional clipboard enterprise policy.
    """
    from .neko_policy import normalize_session_policy

    out = json.loads(json.dumps(existing)) if existing else {"policies": {}}
    policies = out.setdefault("policies", {})
    pol = normalize_session_policy(policy)
    if not pol["download"]:
        # 3 = Block all downloads (Mozilla enterprise policy).
        policies["DownloadRestrictions"] = 3
    else:
        policies.pop("DownloadRestrictions", None)
    return out



def default_empty_policy(*, firefox_wrap: bool) -> dict[str, Any]:
    return {"policies": {}} if firefox_wrap else {}


def load_base_policy(
    cache_root: Path,
    digest: str,
    image_id: str,
    image_ref: str,
    container_path: str,
    *,
    firefox_wrap: bool,
    reader: ImageFileReader | None,
) -> dict[str, Any]:
    base_file = base_policy_path(cache_root, digest, image_id)
    if base_file.is_file():
        try:
            loaded = json.loads(base_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return loaded
        except (json.JSONDecodeError, OSError):
            logger.warning("corrupt base policy cache %s", base_file)
    base = default_empty_policy(firefox_wrap=firefox_wrap)
    if reader is not None:
        raw = reader(image_ref, container_path)
        if raw:
            try:
                loaded = json.loads(raw.decode("utf-8"))
                if isinstance(loaded, dict):
                    base = loaded
            except (json.JSONDecodeError, UnicodeDecodeError):
                logger.warning("could not parse base policies from %s", container_path)
    base_file.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_json(base_file, base)
    return base


def _atomic_write_json(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if parent_is_setgid_volume(path.parent):
        fd, tmp_name = tempfile.mkstemp(prefix=".goblin-overlay-", suffix=".tmp", dir=path.parent)
        try:
            apply_shared_volume_file_metadata(
                fd, path.parent, mode=SESSION_BROWSER_FILE_MODE
            )
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        finalize_shared_volume_file(path, mode=SESSION_BROWSER_FILE_MODE)
    else:
        path.write_text(text, encoding="utf-8")
        path.chmod(SESSION_BROWSER_FILE_MODE)


def write_session_overlay(path: Path, doc: dict[str, Any]) -> None:
    _atomic_write_json(path, doc)
    if not parent_is_setgid_volume(path.parent):
        path.chmod(SESSION_BROWSER_FILE_MODE)
    else:
        finalize_shared_volume_file(path, mode=SESSION_BROWSER_FILE_MODE)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if parent_is_setgid_volume(path.parent):
        fd, tmp_name = tempfile.mkstemp(prefix=".goblin-ca-", suffix=".tmp", dir=path.parent)
        try:
            apply_shared_volume_file_metadata(
                fd, path.parent, mode=SESSION_BROWSER_FILE_MODE
            )
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        finalize_shared_volume_file(path, mode=SESSION_BROWSER_FILE_MODE)
    else:
        path.write_bytes(data)
        path.chmod(SESSION_BROWSER_FILE_MODE)


def prepare_appliance_ca_bind(
    *,
    session_id: str,
    image_id: str,
    image_ref: str,
    cache_root: Path,
    ca_source: Path,
) -> PolicyBind:
    """Copy the appliance CA under the state-root overlay tree for a session bind.

    The runner refuses binds outside ``GOBLIN_STATE_DIR``. ``GOBLIN_TLS_CA`` lives
    under ``/run/secrets/`` inside control, so it must not be passed through as a
    Docker bind host path. The copy sits next to the session policy overlay.
    """
    src = Path(ca_source)
    if not src.is_file():
        raise ValueError(f"appliance CA missing at {src}")
    iid = (image_id or "firefox").strip().lower() or "firefox"
    digest = digest_from_ref(image_ref)
    if not digest:
        raise ValueError("appliance CA bind requires a digest-pinned image ref")
    ensure_overlay_dirs(cache_root)
    dest = session_ca_path(cache_root, digest, iid, session_id)
    _atomic_write_bytes(dest, src.read_bytes())
    return PolicyBind(host_path=dest, container_path=APPLIANCE_CA_CONTAINER)


def prepare_policy_bind(
    *,
    session_id: str,
    image_id: str,
    image_ref: str,
    url: str,
    cache_root: Path,
    reader: ImageFileReader | None,
    data_proxy: str | None = None,
    ca_container_path: str | None = None,
    require_gateway_proxy: bool = False,
    install_ca: bool = True,
    session_controls: dict[str, Any] | None = None,
) -> PolicyBind | None:
    """Build overlay JSON on disk; return ro bind mount for the session container.

    When ``require_gateway_proxy`` is set, a locked manual Proxy is mandatory even
    without a start URL. ``install_ca`` is appliance-only (standalone may lock the
    proxy without an enterprise CA bind). ``session_controls`` always merge into
    Firefox-family overlays when provided (download block, etc.).
    """
    url = (url or "").strip()
    proxy = (data_proxy or "").strip()
    controls = session_controls
    if require_gateway_proxy and not proxy:
        raise ValueError("gateway proxy address is required")
    need_controls = controls is not None
    if not url and not (require_gateway_proxy and proxy) and not need_controls:
        return None
    iid = (image_id or "firefox").strip().lower()
    if iid not in _IMAGE_POLICY:
        logger.warning("start URL ignored for unknown image_id=%s", iid)
        if require_gateway_proxy and proxy:
            raise ValueError(f"gateway proxy requires a known image_id, got {iid!r}")
        return None
    container_path, firefox_wrap = _IMAGE_POLICY[iid]
    digest = digest_from_ref(image_ref)
    if not digest:
        raise ValueError("start URL requires a digest-pinned image ref")

    ensure_overlay_dirs(cache_root)
    base = load_base_policy(
        cache_root,
        digest,
        iid,
        image_ref,
        container_path,
        firefox_wrap=firefox_wrap,
        reader=reader,
    )
    merged = base
    if url:
        merged = merge_start_url_policy(merged, url, firefox_wrap=firefox_wrap)
    if require_gateway_proxy or proxy:
        if not proxy:
            raise ValueError("gateway proxy address is required")
        if not firefox_wrap:
            raise ValueError("gateway proxy policy is only supported for Firefox-family images")
        merged = merge_gateway_proxy_policy(
            merged,
            data_proxy=proxy,
            ca_container_path=(ca_container_path or APPLIANCE_CA_CONTAINER) if install_ca else None,
            install_ca=install_ca,
        )
        policies = merged.get("policies") or {}
        if not isinstance(policies.get("Proxy"), dict) or not policies["Proxy"].get("Locked"):
            raise ValueError("session policy missing locked Proxy")
    if need_controls and firefox_wrap:
        merged = merge_session_controls_policy(merged, controls)
    elif need_controls and not firefox_wrap:
        logger.warning("session controls Firefox policies skipped for image_id=%s", iid)
    host = session_overlay_path(cache_root, digest, iid, session_id)
    write_session_overlay(host, merged)
    return PolicyBind(host_path=host, container_path=container_path)


def policy_bind_spec(bind: PolicyBind) -> str:
    return f"{bind.host_path}:{bind.container_path}:ro"


def discard_session_overlay(
    cache_root: Path,
    *,
    digest: str,
    image_id: str,
    session_id: str,
) -> bool:
    removed = False
    for path in (
        session_overlay_path(cache_root, digest, image_id, session_id),
        session_ca_path(cache_root, digest, image_id, session_id),
        legacy_overlay_path(cache_root, digest, image_id, session_id),
    ):
        if path.is_file():
            path.unlink()
            removed = True
    return removed


def discard_overlay_for_row(
    cache_root: Path,
    catalog: dict[str, Any],
    row: dict[str, Any],
    *,
    enable_tor: bool,
    require_digest: bool,
) -> None:
    from .catalog import CatalogError, image_pull_ref, resolve_image

    target = row.get("target_url")
    if not target:
        return
    try:
        image = resolve_image(
            catalog,
            str(row.get("image_id") or "firefox"),
            enable_tor=enable_tor,
            require_digest=require_digest,
        )
    except CatalogError:
        return
    ref = image_pull_ref(image)
    digest = digest_from_ref(ref or "")
    if not digest:
        return
    discard_session_overlay(
        cache_root,
        digest=digest,
        image_id=str(image["id"]),
        session_id=str(row["id"]),
    )


def sweep_orphan_session_overlays(cache_root: Path, active_session_ids: set[str]) -> int:
    """Remove per-session overlay files for sessions that are not active."""
    if not cache_root.is_dir():
        return 0
    removed = 0
    for path in cache_root.rglob(f"{SESSIONS_SUBDIR}/*.json"):
        sid = path.stem
        if sid not in active_session_ids:
            path.unlink(missing_ok=True)
            removed += 1
    for path in cache_root.rglob(f"{SESSIONS_SUBDIR}/*{APPLIANCE_CA_HOST_SUFFIX}"):
        sid = path.name.removesuffix(APPLIANCE_CA_HOST_SUFFIX)
        if sid not in active_session_ids:
            path.unlink(missing_ok=True)
            removed += 1
    for path in cache_root.rglob("*-policies.json"):
        if path.name == BASE_POLICY_FILE:
            continue
        # legacy: gbl_xxx-policies.json
        sid = path.name.removesuffix("-policies.json")
        if sid not in active_session_ids:
            path.unlink(missing_ok=True)
            removed += 1
    return removed