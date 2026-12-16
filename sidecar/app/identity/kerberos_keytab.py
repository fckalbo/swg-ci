"""IdP Kerberos keytab custody helpers (W5-SSO slice a).

Host path defaults to ``/var/lib/amastan/kerberos/idp.keytab``.
Directory mode ``2750`` owner sidecar (10005) group ``SWG_KERBEROS_GID`` (G);
file mode ``0640`` same ownership. Never world-readable, never gid 0.
Never log or return raw key material — only metadata (sha256, size, mode, parse status).
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

KEYTAB_MAX_BYTES = 64 * 1024
_SPN_RE = re.compile(r"^HTTP/([A-Za-z0-9._-]+)(@[A-Za-z0-9.-]+)?$")

# Expected custody modes (octal).
DIR_MODE = 0o2750
FILE_MODE = 0o640


@dataclass(frozen=True)
class KeytabMeta:
    present: bool
    path_basename: str
    mode: str | None
    size: int
    sha256: str | None
    uploaded_at: str | None
    spn: str | None
    kvno: int | None
    parse_ok: bool | None
    parse_detail: str | None
    custody_ok: bool | None = None
    custody_detail: str | None = None
    group: int | None = None


def kerberos_gid() -> int:
    from .. import config

    return int(getattr(config, "SWG_KERBEROS_GID", 10006) or 10006)


def keytab_dir(path: str | Path | None = None) -> Path:
    from .. import config

    raw = path or getattr(config, "SWG_KERBEROS_DIR", None) or "/var/lib/amastan/kerberos"
    return Path(str(raw))


def idp_keytab_path(path: str | Path | None = None) -> Path:
    from .. import config

    raw = path or getattr(config, "SWG_KERBEROS_IDP_KEYTAB_PATH", None)
    if raw:
        return Path(str(raw))
    return keytab_dir() / "idp.keytab"


def _apply_dir_custody(directory: Path) -> None:
    """Enforce 2750 and group G on the keytab directory (never world bits, never gid 0)."""
    gid = kerberos_gid()
    try:
        os.chmod(directory, DIR_MODE)
    except OSError:
        logger.warning("kerberos dir chmod 2750 failed path=%s", directory.name)
    if gid != 0:
        try:
            # Owner may chown group to a group it belongs to; root can always.
            os.chown(directory, -1, gid)
        except OSError:
            logger.warning("kerberos dir chgrp %s failed path=%s", gid, directory.name)


def ensure_keytab_dir(directory: Path | None = None) -> Path:
    """Create the kerberos directory at 2750 / group G if missing (idempotent)."""
    d = directory or keytab_dir()
    d.mkdir(parents=True, exist_ok=True)
    _apply_dir_custody(d)
    return d


def parse_spn_host(spn: str) -> str | None:
    """Return the HTTP service host from ``HTTP/<host>@REALM`` (or None if malformed)."""
    m = _SPN_RE.match((spn or "").strip())
    if not m:
        return None
    return m.group(1).lower()


def oidc_browser_host(issuer_url: str | None = None) -> str:
    """Hostname the browser uses for Keycloak / OIDC (IdP SPN host must match)."""
    from urllib.parse import urlparse

    from .. import config

    raw = (issuer_url or getattr(config, "OIDC_ISSUER_URL", "") or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    return (parsed.hostname or "").lower()


def assert_spn_matches_browser_host(spn: str, *, issuer_url: str | None = None) -> str:
    """Raise ValueError when SPN host ≠ OIDC/Keycloak browser host (design §1.3 / review soft-P2)."""
    host = parse_spn_host(spn)
    if not host:
        raise ValueError("SPN must look like HTTP/<keycloak-browser-host>@REALM")
    expected = oidc_browser_host(issuer_url)
    if not expected:
        raise ValueError("OIDC issuer URL is not configured; cannot validate Kerberos principal host")
    if host != expected:
        raise ValueError(
            f"Kerberos principal host {host!r} must equal the Keycloak browser host {expected!r} "
            "(not the Admin UI hostname unless /realms/ is same-origin)"
        )
    return host


def _parse_keytab_header(raw: bytes) -> tuple[bool, str | None, int | None]:
    """Best-effort keytab header parse without printing key material.

    Returns ``(parse_ok, detail, kvno)``. Only logs parse_ok / parse_failed.
    """
    if len(raw) < 2:
        return False, "too_short", None
    version = (raw[0] << 8) | raw[1]
    if version not in (0x0501, 0x0502):
        return False, "bad_version", None
    # Optional: first entry length + kvno for v5. Do not decode keys.
    kvno: int | None = None
    try:
        if len(raw) >= 6:
            # After version, MIT keytab entries start with a 32-bit size (signed).
            entry_len = struct.unpack(">i", raw[2:6])[0]
            if entry_len > 0 and len(raw) >= 6 + min(entry_len, 4):
                # kvno is near the end of the entry in classic layout; leave None if unsure.
                kvno = None
    except Exception:
        return False, "parse_failed", None
    return True, "parse_ok", kvno


def validate_keytab_bytes(raw: bytes) -> tuple[bool, str | None, int | None]:
    if not raw:
        raise ValueError("empty_keytab")
    if len(raw) > KEYTAB_MAX_BYTES:
        raise ValueError("keytab_too_large")
    ok, detail, kvno = _parse_keytab_header(raw)
    if ok:
        logger.info("kerberos keytab parse_ok")
    else:
        logger.info("kerberos keytab parse_failed detail=%s", detail)
    return ok, detail, kvno


def check_keytab_custody(
    *,
    directory: Path | None = None,
    keytab: Path | None = None,
    expected_gid: int | None = None,
) -> dict[str, Any]:
    """Require dir 2750 + group G and file 0640 + group G. Never ok on 0600/0644/world/wrong group."""
    gid = int(expected_gid if expected_gid is not None else kerberos_gid())
    d = directory or keytab_dir()
    f = keytab or idp_keytab_path()
    faults: list[str] = []

    if not d.is_dir():
        faults.append("dir_missing")
    else:
        st = d.stat()
        mode = st.st_mode & 0o7777
        if mode != DIR_MODE:
            faults.append(f"dir_mode_{mode:04o}")
        if st.st_mode & 0o002:
            faults.append("dir_world_writable")
        if st.st_mode & 0o004:
            faults.append("dir_world_readable")
        if st.st_gid != gid:
            faults.append(f"dir_group_{st.st_gid}")
        if st.st_gid == 0:
            faults.append("dir_group_root")

    if not f.is_file():
        # Absent keytab is not a custody fault by itself (operator has not uploaded yet).
        return {
            "ok": len(faults) == 0,
            "detail": ",".join(faults) if faults else "keytab_absent",
            "faults": faults,
            "expected_gid": gid,
            "dir_mode": f"{d.stat().st_mode & 0o7777:04o}" if d.is_dir() else None,
            "file_mode": None,
            "file_group": None,
        }

    fst = f.stat()
    fmode = fst.st_mode & 0o777
    if fmode != FILE_MODE:
        faults.append(f"file_mode_{fmode:04o}")
    if fmode == 0o600:
        faults.append("file_mode_0600")
    if fmode == 0o644:
        faults.append("file_mode_0644")
    if fst.st_mode & 0o004:
        faults.append("file_world_readable")
    if fst.st_mode & 0o002:
        faults.append("file_world_writable")
    if fst.st_gid != gid:
        faults.append(f"file_group_{fst.st_gid}")
    if fst.st_gid == 0:
        faults.append("file_group_root")

    ok = len(faults) == 0
    return {
        "ok": ok,
        "detail": "custody_ok" if ok else ",".join(dict.fromkeys(faults)),
        "faults": faults,
        "expected_gid": gid,
        "dir_mode": f"{d.stat().st_mode & 0o7777:04o}" if d.is_dir() else None,
        "file_mode": f"{fmode:04o}",
        "file_group": fst.st_gid,
    }


def write_idp_keytab(raw: bytes, *, spn: str | None = None) -> KeytabMeta:
    """Atomic write of IdP keytab at 0640; directory 2750 group G. Never logs bytes."""
    validate_keytab_bytes(raw)
    if spn:
        assert_spn_matches_browser_host(spn)
    parse_ok, parse_detail, kvno = _parse_keytab_header(raw)
    directory = ensure_keytab_dir()
    dest = idp_keytab_path()
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    # Temp file in the setgid dir inherits group G; force 0640 before rename.
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, FILE_MODE)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, FILE_MODE)
    gid = kerberos_gid()
    if gid != 0:
        try:
            os.chown(tmp, -1, gid)
        except OSError:
            logger.warning("kerberos keytab tmp chgrp %s failed", gid)
    os.replace(tmp, dest)
    os.chmod(dest, FILE_MODE)
    if gid != 0:
        try:
            os.chown(dest, -1, gid)
        except OSError:
            logger.warning("kerberos keytab chgrp %s failed", gid)
    _apply_dir_custody(directory)
    digest = hashlib.sha256(raw).hexdigest()
    from datetime import datetime, timezone

    uploaded_at = datetime.now(timezone.utc).isoformat()
    # Persist declared SPN beside the keytab (metadata only — not secret).
    meta_path = directory / "idp.spn"
    if spn:
        meta_path.write_text(spn.strip() + "\n", encoding="utf-8")
        os.chmod(meta_path, FILE_MODE)
        if gid != 0:
            try:
                os.chown(meta_path, -1, gid)
            except OSError:
                pass
    st = dest.stat()
    custody = check_keytab_custody(directory=directory, keytab=dest, expected_gid=gid)
    return KeytabMeta(
        present=True,
        path_basename=dest.name,
        mode=f"{st.st_mode & 0o777:04o}",
        size=st.st_size,
        sha256=digest,
        uploaded_at=uploaded_at,
        spn=(spn.strip() if spn else _read_declared_spn()),
        kvno=kvno,
        parse_ok=parse_ok,
        parse_detail=parse_detail,
        custody_ok=bool(custody.get("ok")),
        custody_detail=str(custody.get("detail") or None),
        group=st.st_gid,
    )


def _read_declared_spn() -> str | None:
    p = keytab_dir() / "idp.spn"
    if not p.is_file():
        return None
    try:
        return p.read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def shred_idp_keytab() -> None:
    """Overwrite + unlink IdP keytab and declared SPN metadata."""
    dest = idp_keytab_path()
    if dest.is_file():
        try:
            size = dest.stat().st_size
            with open(dest, "r+b", buffering=0) as fh:
                fh.write(b"\x00" * size)
                fh.flush()
                os.fsync(fh.fileno())
        except OSError:
            logger.warning("kerberos keytab shred overwrite failed")
        try:
            dest.unlink()
        except OSError:
            logger.warning("kerberos keytab unlink failed")
    spn_path = keytab_dir() / "idp.spn"
    if spn_path.is_file():
        try:
            spn_path.unlink()
        except OSError:
            pass


def read_keytab_meta() -> KeytabMeta:
    dest = idp_keytab_path()
    if not dest.is_file():
        custody = check_keytab_custody()
        return KeytabMeta(
            present=False,
            path_basename=dest.name,
            mode=None,
            size=0,
            sha256=None,
            uploaded_at=None,
            spn=_read_declared_spn(),
            kvno=None,
            parse_ok=None,
            parse_detail=None,
            custody_ok=bool(custody.get("ok")) if keytab_dir().is_dir() else None,
            custody_detail=str(custody.get("detail") or None),
            group=None,
        )
    try:
        raw = dest.read_bytes()
    except OSError:
        return KeytabMeta(
            present=False,
            path_basename=dest.name,
            mode=None,
            size=0,
            sha256=None,
            uploaded_at=None,
            spn=_read_declared_spn(),
            kvno=None,
            parse_ok=False,
            parse_detail="unreadable",
            custody_ok=False,
            custody_detail="unreadable",
            group=None,
        )
    st = dest.stat()
    parse_ok, parse_detail, kvno = _parse_keytab_header(raw)
    custody = check_keytab_custody()
    return KeytabMeta(
        present=True,
        path_basename=dest.name,
        mode=f"{st.st_mode & 0o777:04o}",
        size=st.st_size,
        sha256=hashlib.sha256(raw).hexdigest(),
        uploaded_at=None,
        spn=_read_declared_spn(),
        kvno=kvno,
        parse_ok=parse_ok,
        parse_detail=parse_detail,
        custody_ok=bool(custody.get("ok")),
        custody_detail=str(custody.get("detail") or None),
        group=st.st_gid,
    )


def meta_public_dict(meta: KeytabMeta) -> dict[str, Any]:
    return {
        "present": meta.present,
        "path_basename": meta.path_basename,
        "mode": meta.mode,
        "size": meta.size,
        "sha256": meta.sha256,
        "uploaded_at": meta.uploaded_at,
        "spn": meta.spn,
        "kvno": meta.kvno,
        "parse_ok": meta.parse_ok,
        "parse_detail": meta.parse_detail,
        "custody_ok": meta.custody_ok,
        "custody_detail": meta.custody_detail,
        "group": meta.group,
    }
