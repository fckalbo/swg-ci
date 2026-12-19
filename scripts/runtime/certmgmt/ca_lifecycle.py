"""Guided MITM CA rotation — never silently replaces the active root."""

from __future__ import annotations

import datetime as dt
import errno
import json
import logging
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from . import crypto as cert_crypto
from . import params as cert_params
from .ca_store import cert_meta, fingerprint_sha256, load_pem_cert
from .envoy_public import (
    ENVOY_ALLOWLIST,
    EnvoyDirectoryError,
    _copy_mode_from_source,
    ensure_envoy_mountpoint,
    prune_envoy_directory,
    stage_envoy_data,
    stage_envoy_file,
)

LOG = logging.getLogger("certmgmt.ca_lifecycle")

STAGE_DIRNAME = ".ca-rotate"
# Documented operator SLA to confirm a staged CA. Never silent-activate.
_DEFAULT_CA_CONFIRM_SLA_HOURS = 24.0


class CaRotationConflict(Exception):
    """Staged CA already pending confirm."""


def ca_confirm_sla_hours() -> float:
    """Hours an admin has to confirm a staged CA. Override with CA_CONFIRM_SLA_HOURS."""
    raw = (os.getenv("CA_CONFIRM_SLA_HOURS") or "").strip()
    if raw:
        try:
            value = float(raw)
            if value > 0:
                return value
        except ValueError:
            pass
    return _DEFAULT_CA_CONFIRM_SLA_HOURS


def _parse_staged_at(raw: Any) -> dt.datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _staged_at_utc(data: dict[str, Any], ca_cert: Path) -> dt.datetime:
    parsed = _parse_staged_at(data.get("staged_at"))
    if parsed is not None:
        return parsed
    for path in (_stage_dir(ca_cert) / "state.json", staged_ca_path(ca_cert)):
        if path.is_file():
            return dt.datetime.fromtimestamp(path.stat().st_mtime, tz=dt.timezone.utc)
    return dt.datetime.now(dt.timezone.utc)


def timeout_no_admin_action(data: dict[str, Any], ca_cert: Path) -> dict[str, Any]:
    """Elapsed time vs 24h confirm SLA. Does not auto-promote the staged CA."""
    sla = ca_confirm_sla_hours()
    staged_at = _staged_at_utc(data, ca_cert)
    elapsed = (dt.datetime.now(dt.timezone.utc) - staged_at).total_seconds() / 3600.0
    if elapsed < 0:
        elapsed = 0.0
    return {
        "sla_hours": sla,
        "elapsed_hours": round(elapsed, 3),
        "exceeded": elapsed >= sla,
        "staged_at": staged_at.isoformat(),
    }


class CaActivationError(Exception):
    """The activation cannot complete; nothing was changed (the staged CA stays pending)."""


class UnsafeSourceError(CaActivationError):
    """W2-PF11: a path the activation reads from or writes to is a link, not a regular file
    (or directory), or not what that place is for (a private key where certificates go, the
    CA key where the Envoy leaf key goes). Never published; never written through."""


def _reason(e: BaseException) -> str:
    """The cause of a failure for the operator: no host path, no key material."""
    return getattr(e, "strerror", None) or type(e).__name__


def _tls_bump_unreadable_activation_error(e: OSError) -> CaActivationError:
    """Map a tls-bump/ probe/read OSError to CaActivationError (never a raw PermissionError)."""
    return CaActivationError(
        f"cannot access certs/tls-bump: {_reason(e)}. CA not activated; "
        "restart the appliance stack (it gives the folder to the certificate manager), "
        "then confirm again"
    )


def _require_dest_dir(path: Path, label: str) -> None:
    """Refuse a destination directory that is a link or not a directory (W2-PF11 round 3)."""
    if not os.path.lexists(path):
        return
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise UnsafeSourceError(f"{label} is a link: refused")
    if not stat.S_ISDIR(st.st_mode):
        raise UnsafeSourceError(f"{label} is not a directory: refused")


def _require_dest_file(path: Path, label: str) -> None:
    """Refuse a write target that exists as a link or not a regular file (W2-PF11 round 3)."""
    if not os.path.lexists(path):
        return
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise UnsafeSourceError(f"{label} is a link: refused")
    if not stat.S_ISREG(st.st_mode):
        raise UnsafeSourceError(f"{label} is not a regular file: refused")


def _stage_dir(ca_cert: Path) -> Path:
    root = ca_cert.parent / STAGE_DIRNAME
    _require_dest_dir(root, f"certs/{STAGE_DIRNAME}")
    if not os.path.lexists(root):
        root.mkdir(parents=True, exist_ok=True)
        _require_dest_dir(root, f"certs/{STAGE_DIRNAME}")
    return root


def staged_ca_path(ca_cert: Path) -> Path:
    return _stage_dir(ca_cert) / "ca.crt.new"


def staged_interception_ca_path(ca_cert: Path) -> Path:
    """Staged interception (TLS bump) CA — same rotation channel as the appliance CA."""
    return _stage_dir(ca_cert) / "interception.crt.new"


def staged_interception_key_path(ca_cert: Path) -> Path:
    return _stage_dir(ca_cert) / "interception.key.new"


def _atomic_write_text(path: Path, text: str, *, mode: int | None = None) -> None:
    """Write via a new file (O_EXCL|O_NOFOLLOW) + replace; never through a destination link."""
    _require_dest_dir(path.parent, str(path.parent))
    path.parent.mkdir(parents=True, exist_ok=True)
    _require_dest_file(path, str(path))
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            os.chmod(tmp_path, mode)
        # Re-check: a link planted between the check and the rename is replaced as an inode
        # (Linux rename does not follow), but refuse so confirm fails closed before publish.
        _require_dest_file(path, str(path))
        tmp_path.replace(path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def start_ca_rotation(
    *,
    ca_cert: Path,
    ca_key: Path,
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a staged CA keypair; does not activate until confirm."""
    recover_interrupted_activation(ca_cert=ca_cert, ca_key=ca_key)
    opts = cert_params.validate_ca_params(body)
    stage = _stage_dir(ca_cert)
    state = rotation_state(ca_cert)
    if state.get("status") == "pending_confirm" and staged_ca_path(ca_cert).is_file():
        raise CaRotationConflict(
            "Staged CA already pending confirm; download/confirm or POST abort (keeps .ca-rotate/backup)"
        )

    # Every check that can refuse (incl. unreadable tls-bump → CaActivationError) must
    # run before any staged write. A refused start leaves no ca.crt.new / ca.key.new /
    # interception.*.new / state.json behind.
    bump_dir = ca_cert.parent / "tls-bump"
    # Only probe tls-bump/ when an Amastan Appliance CA rotation might stage interception.
    # Unified "Next CA" / Pilot starts must not fail closed on a legacy unreadable bump —
    # confirm maps that OSError to CaActivationError instead.
    bump_independent = False
    if (
        opts["common_name"] == cert_crypto.APPLIANCE_CA_CN
        and bump_dir.is_dir()
        and not bump_dir.is_symlink()
    ):
        try:
            bump_independent = tls_bump_has_independent_interception_ca(ca_cert.parent)
        except OSError as e:
            raise _tls_bump_unreadable_activation_error(e) from e
    # W4-CA / Q9: stage a new interception CA only for the dual-CA transition off a
    # legacy shared (or empty) bump when rotating to Amastan Appliance CA. An already
    # split box must keep its live interception pair: activating a new appliance CA
    # must not write into tls-bump/ (confirm skips via prepare_tls_bump_ca_copy).
    # Legacy unified rotations (Pilot / lab "Next CA") keep copying the appliance CA
    # into tls-bump so enrolled boxes and existing tests stay intact.
    stage_interception = (
        opts["common_name"] == cert_crypto.APPLIANCE_CA_CN
        and bump_dir.is_dir()
        and not bump_dir.is_symlink()
        and not bump_independent
    )

    valid_days = int(opts["validity_years"]) * 365
    cert_pem, key_pem = cert_crypto.generate_ca_pem(
        common_name=opts["common_name"],
        valid_days=valid_days,
        organization=opts.get("organization"),
        organizational_unit=opts.get("organizational_unit"),
        country=opts.get("country"),
        key_size=opts["key_size"],
    )
    new_crt = stage / "ca.crt.new"
    new_key = stage / "ca.key.new"
    written: list[Path] = []
    interception_meta: dict[str, Any] | None = None
    try:
        _atomic_write_text(new_crt, cert_pem)
        written.append(new_crt)
        _atomic_write_text(new_key, key_pem, mode=0o600)
        written.append(new_key)

        if stage_interception:
            inter_pem, inter_key = cert_crypto.generate_ca_pem(
                common_name=cert_crypto.INTERCEPTION_CA_CN,
                valid_days=valid_days,
                organization=opts.get("organization") or "Amastan",
                organizational_unit=opts.get("organizational_unit"),
                country=opts.get("country"),
                key_size=opts["key_size"],
            )
            inter_crt = staged_interception_ca_path(ca_cert)
            inter_key_path = staged_interception_key_path(ca_cert)
            _atomic_write_text(inter_crt, inter_pem)
            written.append(inter_crt)
            _atomic_write_text(inter_key_path, inter_key, mode=0o600)
            written.append(inter_key_path)
            inter_cert = load_pem_cert(inter_crt)
            interception_meta = {
                "subject_cn": cert_crypto.INTERCEPTION_CA_CN,
                "fingerprint_sha256": fingerprint_sha256(inter_cert),
                "subject": inter_cert.subject.rfc4514_string(),
            }

        staged = load_pem_cert(new_crt)
        staged_at = dt.datetime.now(dt.timezone.utc).isoformat()
        meta = {
            "status": "pending_confirm",
            "message": (
                "Staged new CA. Download/push the staged root to agents, then confirm. "
                "Never silent-activate."
            ),
            "fingerprint_sha256": fingerprint_sha256(staged),
            "subject": staged.subject.rfc4514_string(),
            "subject_cn": opts["common_name"],
            "not_after": cert_meta(new_crt).get("not_after"),
            "staged_at": staged_at,
            "params": {
                "common_name": opts["common_name"],
                "organization": opts.get("organization"),
                "organizational_unit": opts.get("organizational_unit"),
                "country": opts.get("country"),
                "validity_years": opts["validity_years"],
                "key_size": opts["key_size"],
            },
        }
        if interception_meta is not None:
            meta["interception"] = interception_meta
            meta["message"] = (
                "Staged new appliance CA and interception CA. Agents trust both via dual-CA "
                "staging; confirm remints :8443 from the appliance CA and publishes the "
                "interception CA to the TLS bump. Never silent-activate."
            )
        meta["timeout_no_admin_action"] = timeout_no_admin_action(meta, ca_cert)
        state_path = stage / "state.json"
        _atomic_write_text(state_path, json.dumps(meta))
        written.append(state_path)
    except Exception:
        # Mid-write failure: remove only what this call wrote (never the live pair).
        for path in written:
            path.unlink(missing_ok=True)
        raise

    LOG.info("Staged new CA under %s (awaiting confirm) cn=%s", stage, opts["common_name"])
    return meta


def _publish_tls_pair(
    *,
    stage_key: Path,
    stage_crt: Path,
    live_key: Path,
    live_crt: Path,
    key_mode: int,
) -> None:
    """Replace key then cert back-to-back so watchers never see a half pair."""
    try:
        from scripts.runtime import cert_rotation_lib as crl
    except ImportError:
        import cert_rotation_lib as crl  # type: ignore

    os.chmod(stage_key, key_mode)
    crl.atomic_replace(stage_key, live_key)
    crl.atomic_replace(stage_crt, live_crt)


def _read_regular(path: Path, label: str) -> bytes:
    """PATH's bytes, only if it is a regular file reached without following a link (certs/ is
    the certificate manager's: a link there could point at the CA key). FileNotFoundError when
    it does not exist."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        raise
    except OSError as e:
        raise UnsafeSourceError(f"{label} is a link or cannot be read without following one: refused") from e
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafeSourceError(f"{label} is not a regular file: refused")
        with os.fdopen(os.dup(fd), "rb") as f:
            return f.read()
    finally:
        os.close(fd)


_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
# CERTIFICATE blocks only (label matched literally). Remainder after removal must be whitespace.
_CERT_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def _require_certificates(data: bytes, label: str) -> bytes:
    """DATA holds one or more PEM CERTIFICATE blocks and nothing else.

    W2-PF11 round 3: after removing those blocks, only whitespace may remain (no case-sensitive
    private-key needle — lower-case armour, text, DER, or any other trailer is refused).
    """
    blocks = list(_CERT_BLOCK.finditer(data))
    if not blocks:
        raise UnsafeSourceError(
            f"{label} does not hold only certificates (a private key or another object): refused"
        )
    remainder = _CERT_BLOCK.sub(b"", data)
    if remainder.strip():
        raise UnsafeSourceError(
            f"{label} does not hold only certificates (a private key or another object): refused"
        )
    from cryptography import x509

    for m in blocks:
        try:
            x509.load_pem_x509_certificate(m.group(0))
        except Exception as e:
            raise UnsafeSourceError(f"{label} holds a certificate that does not parse: refused") from e
    return data


def _require_private_key(data: bytes, label: str, *, not_this: bytes | None = None) -> bytes:
    """DATA is one private key PEM, and not NOT_THIS (the CA key).

    W2-PF11 round 3: compare loaded keys (public key DER / public numbers), not raw PEM bytes,
    so a PKCS#1 re-encoding of the CA key is refused. A blob that does not load is refused. If
    not_this is set and cannot be loaded, the check cannot verify and fails closed.
    """
    blocks = _PEM_BLOCK.findall(data)
    if len(blocks) != 1 or not blocks[0][0].endswith(b"PRIVATE KEY"):
        raise UnsafeSourceError(f"{label} is not a private key: refused")
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
        load_pem_private_key,
    )

    try:
        key = load_pem_private_key(data, password=None)
    except Exception as e:
        raise UnsafeSourceError(f"{label} is not a private key: refused") from e
    if not_this is not None:
        try:
            other = load_pem_private_key(not_this, password=None)
        except Exception as e:
            raise UnsafeSourceError(f"{label} is the CA private key: refused") from e
        pub = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        other_pub = other.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        if pub == other_pub:
            raise UnsafeSourceError(f"{label} is the CA private key: refused")
    return data


# W2-PF3 round 2: certs/tls-bump is the certificate manager's folder with the TLS bump's group,
# set-group-id (stack start: prep_tls_bump_ca), so a file made here gets the bump's group; the
# key is published 0440 (the manager and the bump's group, no other uid).
TLS_BUMP_KEY_MODE = 0o440
TLS_BUMP_CRT_MODE = 0o444


def _write_new(path: Path, data: bytes) -> None:
    """A new file, 0600 from its first instant, never through a planted link.

    An existing regular file at PATH is replaced (unlink then O_EXCL|O_NOFOLLOW). A link or
    non-regular destination is refused with UnsafeSourceError before any byte is written.
    """
    _require_dest_file(path, str(path))
    path.unlink(missing_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as e:
        # ELOOP: O_NOFOLLOW hit a link planted after the check. Permission errors stay OSError so
        # callers (tls-bump preflight) can keep their "cannot write … not activated" wording.
        if getattr(e, "errno", None) in (getattr(errno, "ELOOP", 40), getattr(errno, "EEXIST", 17)):
            raise UnsafeSourceError(
                f"{path} is a link or cannot be created without following one: refused"
            ) from e
        raise
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _discard_tls_bump_stage(bump_dir: Path) -> None:
    for name in (".sync.ca.crt", ".sync.ca.key"):
        try:
            (bump_dir / name).unlink(missing_ok=True)
        except OSError:
            pass


def _subject_cn(path: Path) -> str:
    try:
        cert = load_pem_cert(path)
    except Exception:
        return ""
    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        return attr.value or ""
    return ""


def _public_key_spki(path: Path) -> bytes | None:
    """DER SubjectPublicKeyInfo of the certificate at path, or None if unreadable."""
    try:
        cert = load_pem_cert(path)
        return cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except Exception:
        return None


def tls_bump_is_legacy_shared_with_appliance(certs_dir: Path) -> bool:
    """True when certs/tls-bump/ca.crt has the same public key as certs/ca.crt.

    That is the pre-split layout every stack start used to refresh by copying the
    appliance CA into tls-bump/. Enrolled PCs trust that shared root for HTTPS
    inspection — never treat it as a split pair; never silent-split on upgrade.
    """
    bump_crt = certs_dir / "tls-bump" / "ca.crt"
    appliance_crt = certs_dir / "ca.crt"
    if not bump_crt.is_file() or not appliance_crt.is_file():
        return False
    bump_spki = _public_key_spki(bump_crt)
    appliance_spki = _public_key_spki(appliance_crt)
    return bool(bump_spki and appliance_spki and bump_spki == appliance_spki)


def tls_bump_has_independent_interception_ca(certs_dir: Path) -> bool:
    """True when certs/tls-bump holds a distinct interception CA (W4-CA / Q9 split).

    Authoritative check: public key differs from certs/ca.crt. Legacy shared pairs
    (same public key) still receive the appliance CA on confirm. Split boxes must
    not have their interception CA overwritten by the control-plane CA.
    """
    bump_crt = certs_dir / "tls-bump" / "ca.crt"
    if not bump_crt.is_file():
        return False
    if tls_bump_is_legacy_shared_with_appliance(certs_dir):
        return False
    # Any readable bump cert that is not the appliance public key is independent
    # (Amastan Interception CA on new installs, or another distinct root).
    return _public_key_spki(bump_crt) is not None


_LEGACY_SHARED_INTERCEPTION_MSG = (
    "Interception CA shared with appliance CA (legacy) — split through the CA transition"
)
_UNREADABLE_INTERCEPTION_MSG = (
    "Interception CA unreadable by the certificate manager — fix folder owner"
)


def interception_ca_status(certs_dir: Path) -> dict[str, Any]:
    """Operator-facing interception CA status for Certificates / CA status.

    States: ``missing`` / ``legacy_shared`` / ``split`` / ``unreadable``. Legacy
    shared pairs (same public key as the appliance CA) are never reported as split.
    An OSError probing certs/tls-bump/ (legacy bump-owned 0750) is ``unreadable``,
    never a raw exception for the status API.
    """
    from .ca_store import cert_meta

    bump_crt = certs_dir / "tls-bump" / "ca.crt"
    bump_key = certs_dir / "tls-bump" / "ca.key"
    try:
        if not bump_crt.is_file():
            return {
                "present": False,
                "legacy_shared": False,
                "split": False,
                "state": "missing",
                "message": "No certs/tls-bump/ca.crt (no TLS bump interception CA on this box)",
            }
        meta = cert_meta(bump_crt)
        cn = str(meta.get("subject_cn") or _subject_cn(bump_crt) or "")
        not_after = meta.get("not_after")
        if tls_bump_is_legacy_shared_with_appliance(certs_dir):
            return {
                "present": True,
                "legacy_shared": True,
                "split": False,
                "state": "legacy_shared",
                "subject_cn": cn,
                "not_after": not_after,
                "message": _LEGACY_SHARED_INTERCEPTION_MSG,
                "key_present": bump_key.is_file(),
            }
        return {
            "present": True,
            "legacy_shared": False,
            "split": True,
            "state": "split",
            "subject_cn": cn,
            "not_after": not_after,
            "message": (
                f"Interception CA is split from the appliance CA"
                + (f" ({cn})" if cn else "")
            ),
            "key_present": bump_key.is_file(),
        }
    except OSError:
        return {
            "present": False,
            "legacy_shared": False,
            "split": False,
            "state": "unreadable",
            "message": _UNREADABLE_INTERCEPTION_MSG,
        }


def prepare_tls_bump_ca_copy(*, certs_dir: Path, ca_crt_src: Path, ca_key_src: Path) -> Path | None:
    """Stage the CA pair for the TLS bump in certs/tls-bump (renamed into place by
    publish_tls_bump_ca_copy). None when this box has no TLS bump (no folder: nothing created),
    or when the bump already holds an independent interception CA (W4-CA split — do not
    overwrite it with the appliance/control-plane CA).

    Raises CaActivationError when the bump could not use what would be published: the folder
    cannot be written, or it does not give new files the bump's group (not set-group-id). The
    stage files are removed again; the live copy is untouched."""
    bump_dir = certs_dir / "tls-bump"
    if bump_dir.is_symlink():
        raise UnsafeSourceError("certs/tls-bump is a link: refused")
    if not bump_dir.is_dir():
        LOG.info("No %s on this appliance (no TLS bump): no CA copy to hand over", bump_dir)
        return None
    try:
        independent = tls_bump_has_independent_interception_ca(certs_dir)
    except OSError as e:
        # Read of tls-bump/ca.crt (legacy/shared detection) before the write preflight —
        # must not escape as PermissionError (W4-CA round 8 / host gate).
        raise _tls_bump_unreadable_activation_error(e) from e
    if independent:
        LOG.info(
            "certs/tls-bump holds an independent interception CA; not copying the appliance CA"
        )
        return None
    st = os.stat(bump_dir)
    if not st.st_mode & stat.S_ISGID:
        raise CaActivationError(
            f"certs/tls-bump is not set up to share files with the TLS bump (not set-group-id, mode "
            f"{stat.S_IMODE(st.st_mode):o}): the bump could not read the new CA key. CA not activated; "
            "restart the appliance stack (it sets the folder up), then confirm again"
        )
    try:
        crt_data = _require_certificates(_read_regular(ca_crt_src, "the CA certificate"), "the CA certificate")
        key_data = _require_private_key(_read_regular(ca_key_src, "the CA key"), "the CA key")
        _write_new(bump_dir / ".sync.ca.crt", crt_data)
        _write_new(bump_dir / ".sync.ca.key", key_data)
        os.chmod(bump_dir / ".sync.ca.key", TLS_BUMP_KEY_MODE)
        os.chmod(bump_dir / ".sync.ca.crt", TLS_BUMP_CRT_MODE)
        for name in (".sync.ca.crt", ".sync.ca.key"):
            if os.stat(bump_dir / name).st_gid != st.st_gid:
                raise CaActivationError(
                    f"certs/tls-bump/{name} did not get the TLS bump's group (gid {st.st_gid}). "
                    "CA not activated; restart the appliance stack, then confirm again"
                )
    except CaActivationError:
        _discard_tls_bump_stage(bump_dir)
        raise
    except OSError as e:
        _discard_tls_bump_stage(bump_dir)
        raise CaActivationError(
            f"cannot write the TLS bump's CA copy in certs/tls-bump: {_reason(e)}. CA not activated; "
            "restart the appliance stack (it gives the folder to the certificate manager), then confirm again"
        ) from e
    return bump_dir


def publish_tls_bump_ca_copy(bump_dir: Path) -> None:
    """Rename the staged pair over the live one (key first, as the bump's watcher expects)."""
    try:
        from scripts.runtime import cert_rotation_lib as crl
    except ImportError:
        import cert_rotation_lib as crl  # type: ignore

    crl.atomic_replace(bump_dir / ".sync.ca.key", bump_dir / "ca.key")
    crl.atomic_replace(bump_dir / ".sync.ca.crt", bump_dir / "ca.crt")
    LOG.info("Synced TLS bump CA copy under %s", bump_dir)


def prepare_tls_bump_from_paths(*, bump_dir: Path, ca_crt_src: Path, ca_key_src: Path) -> Path:
    """Stage a specific CA pair into certs/tls-bump/.sync.* (used for staged interception)."""
    if bump_dir.is_symlink():
        raise UnsafeSourceError("certs/tls-bump is a link: refused")
    if not bump_dir.is_dir():
        raise CaActivationError("certs/tls-bump missing: cannot publish interception CA")
    st = os.stat(bump_dir)
    if not st.st_mode & stat.S_ISGID:
        raise CaActivationError(
            f"certs/tls-bump is not set up to share files with the TLS bump (not set-group-id, mode "
            f"{stat.S_IMODE(st.st_mode):o}): the bump could not read the new CA key. CA not activated; "
            "restart the appliance stack (it sets the folder up), then confirm again"
        )
    try:
        crt_data = _require_certificates(
            _read_regular(ca_crt_src, "the interception CA certificate"),
            "the interception CA certificate",
        )
        key_data = _require_private_key(
            _read_regular(ca_key_src, "the interception CA key"),
            "the interception CA key",
        )
        _write_new(bump_dir / ".sync.ca.crt", crt_data)
        _write_new(bump_dir / ".sync.ca.key", key_data)
        os.chmod(bump_dir / ".sync.ca.key", TLS_BUMP_KEY_MODE)
        os.chmod(bump_dir / ".sync.ca.crt", TLS_BUMP_CRT_MODE)
        for name in (".sync.ca.crt", ".sync.ca.key"):
            if os.stat(bump_dir / name).st_gid != st.st_gid:
                raise CaActivationError(
                    f"certs/tls-bump/{name} did not get the TLS bump's group (gid {st.st_gid}). "
                    "CA not activated; restart the appliance stack, then confirm again"
                )
    except CaActivationError:
        _discard_tls_bump_stage(bump_dir)
        raise
    except OSError as e:
        _discard_tls_bump_stage(bump_dir)
        raise CaActivationError(
            f"cannot write the TLS bump's interception CA in certs/tls-bump: {_reason(e)}. "
            "CA not activated; restart the appliance stack, then confirm again"
        ) from e
    return bump_dir


def sync_tls_bump_ca_copy(*, ca_cert: Path, ca_key: Path) -> None:
    """Push the live CA pair into certs/tls-bump/ for the TLS bump watcher."""
    bump_dir = prepare_tls_bump_ca_copy(certs_dir=ca_cert.parent, ca_crt_src=ca_cert, ca_key_src=ca_key)
    if bump_dir is not None:
        publish_tls_bump_ca_copy(bump_dir)


def _require_writable(path: Path, what: str) -> None:
    if path.exists() and not os.access(path, os.W_OK | os.X_OK):
        raise CaActivationError(
            f"cannot write {what}: CA not activated; restart the appliance stack "
            "(it gives the certificate folders to the certificate manager), then confirm again"
        )


def sync_envoy_certs_copy(*, certs_dir: Path, strict: bool = False) -> dict[str, Any]:
    """Copy public Envoy TLS files into certs/envoy/ (never ca.key).

    strict=False (default after CA promote): copy what exists; log errors for
    missing files — confirm must not fail. strict=True: leaf rotation path; raises
    if server leaf or ca.crt are missing.
    """
    try:
        from scripts.runtime import cert_rotation_lib as crl
    except ImportError:
        import cert_rotation_lib as crl  # type: ignore

    try:
        envoy_dir = ensure_envoy_mountpoint(certs_dir)
    except EnvoyDirectoryError as e:
        LOG.error("%s", e)
        if strict:
            raise
        return {"synced": [], "missing": list(ENVOY_ALLOWLIST)}
    ca_key = certs_dir / "ca.key"
    prune_envoy_directory(
        envoy_dir, ca_key=ca_key if ca_key.is_file() else None, certs_dir=certs_dir
    )
    names = ("server.key", "server.crt", "ca.crt")
    synced: list[str] = []
    missing: list[str] = []
    stages: dict[str, Path] = {}

    # W2-PF11 round 2: every source is read without following a link and checked before anything
    # is staged: certificates only in ca.crt/server.crt, a private key that is not the CA's in
    # server.key. Envoy's folder never receives the CA key (F-059).
    try:
        ca_key_bytes = _read_regular(ca_key, "certs/ca.key")
    except FileNotFoundError:
        ca_key_bytes = None
    datas: dict[str, tuple[bytes, int]] = {}
    for name in names:
        src = certs_dir / name
        if src.is_dir() and not src.is_symlink():
            msg = f"Envoy TLS source is a directory: {src}"
            if strict:
                raise IsADirectoryError(msg)
            LOG.error("%s", msg)
            missing.append(name)
            continue
        try:
            data = _read_regular(src, f"certs/{name}")
        except FileNotFoundError:
            data = b""
        if not data:
            msg = f"Envoy TLS source missing or empty: {src}"
            if strict:
                raise FileNotFoundError(msg)
            LOG.error("%s", msg)
            missing.append(name)
            continue
        if name == "server.key":
            _require_private_key(data, "certs/server.key", not_this=ca_key_bytes)
        else:
            _require_certificates(data, f"certs/{name}")
        mode = stat.S_IMODE(os.lstat(src).st_mode) & 0o777
        if name == "server.key":
            mode &= ~0o004
        datas[name] = (data, mode)
    for name, (data, mode) in datas.items():
        stages[name] = stage_envoy_data(data, mode, envoy_dir, f".sync.{name}")
        synced.append(name)

    if "server.key" in stages and "server.crt" in stages:
        key_mode = stages["server.key"].stat().st_mode & 0o777
        _publish_tls_pair(
            stage_key=stages["server.key"],
            stage_crt=stages["server.crt"],
            live_key=envoy_dir / "server.key",
            live_crt=envoy_dir / "server.crt",
            key_mode=key_mode,
        )
    if "ca.crt" in stages:
        crl.atomic_replace(stages["ca.crt"], envoy_dir / "ca.crt")

    prune_envoy_directory(
        envoy_dir, ca_key=ca_key if ca_key.is_file() else None, certs_dir=certs_dir
    )

    if strict and set(synced) != set(ENVOY_ALLOWLIST):
        raise FileNotFoundError(f"incomplete Envoy sync: have {synced}, missing {missing}")

    if synced:
        LOG.info("Synced Envoy public TLS under %s: %s", envoy_dir, ",".join(synced))
    else:
        LOG.error("Envoy public TLS sync under %s copied nothing (missing %s)", envoy_dir, ",".join(missing))

    return {"synced": synced, "missing": missing}


# W2-PF11 (proof attempt 4, K12): what else a CA activation must move.
# - certs/public: the sidecar's copy (desired-state trust, the Windows bundle's ca.crt).
# - certs/sidecar-8443.pem: HAProxy's device control plane :8443, re-issued under the new CA with
#   the same names, written IN PLACE (HAProxy mounts that one file: a new file would stay
#   invisible to it), then HAProxy reloads.
# - the marker STAGE_DIRNAME/ACTIVATION_MARKER, which the host turns into the root-side step
#   (amastan-ca-activated.path: re-sign Goblin's certificate, restart goblin-control and
#   goblin-proxy, reload HAProxy). The certificate manager has no Docker socket (W2-K2).
ACTIVATION_MARKER = "activated"
SIDECAR_8443 = "sidecar-8443.pem"
SIDECAR_8443_DAYS = 365


def _write_in_place(path: Path, data: bytes) -> None:
    """Rewrite PATH's content keeping its inode (single-file mounts: never rename).

    A link or non-regular PATH is refused with UnsafeSourceError; open uses O_NOFOLLOW.
    """
    _require_dest_file(path, str(path))
    if not os.path.lexists(path):
        raise UnsafeSourceError(f"{path} is missing: refused")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0))
    except OSError as e:
        raise UnsafeSourceError(f"{path} is a link or cannot be written without following one: refused") from e
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


def _first_cert_block(text: str) -> str:
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    i = text.index(begin)
    return text[i : text.index(end, i) + len(end)] + "\n"


def _issue_sidecar_8443(*, old_pem: str, ca_cert: Path, ca_key: Path) -> bytes:
    """The :8443 key + chain under the live CA, with the names of the current one."""
    from cryptography import x509

    leaf = x509.load_pem_x509_certificate(_first_cert_block(old_pem).encode())
    cn_attrs = leaf.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    cn = str(cn_attrs[0].value) if cn_attrs else ""
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = [str(v) for v in san.get_values_for_type(x509.DNSName)]
        ips = [str(v) for v in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        dns, ips = [], []
    chain, key = cert_crypto.issue_leaf_pem(
        cn or (ips[0] if ips else "swg-sidecar.local"), ca_cert, ca_key,
        dns_sans=dns, ip_sans=ips, validity_days=SIDECAR_8443_DAYS, organization="AI-SWG",
    )
    return (key + chain).encode()


def sync_public_copy(*, certs_dir: Path) -> bool:
    """certs/public/{ca.crt,server.crt,tls-bump/ca.crt} from the live files (new files renamed into
    place; with no live interception CA its old public copy is removed). False when this box has no
    public copy."""
    try:
        from scripts.runtime import cert_rotation_lib as crl
    except ImportError:
        import cert_rotation_lib as crl  # type: ignore

    public = certs_dir / "public"
    if not public.is_dir() or public.is_symlink():
        return False
    # W2-PF11 round 2: the sidecars mount this as "certificates only": every source is read
    # without following a link and must hold certificates and nothing else, all checked before
    # the first one is written.
    datas: dict[str, bytes] = {}
    for name in ("ca.crt", "server.crt"):
        try:
            data = _read_regular(certs_dir / name, f"certs/{name}")
        except FileNotFoundError:
            continue
        datas[name] = _require_certificates(data, f"certs/{name}")
    # W5 WIN11 sitting: the sidecar hands the live interception (TLS bump) CA to enrolled PCs
    # from /certs/tls-bump/ca.crt, and its /certs is this copy: without it no PC was ever given
    # the interception CA. The certificate only (tls-bump/ca.key is never read here).
    bump = _read_bump_ca_certificate(certs_dir)
    bump_dir_exists = _public_bump_dir_exists(public)
    for name, data in datas.items():
        tmp = public / f".sync.{name}"
        _write_new(tmp, data)
        os.chmod(tmp, 0o444)
        crl.atomic_replace(tmp, public / name)
    dest_dir = public / PUBLIC_BUMP_DIRNAME
    if bump is None:
        # No live interception CA: never leave an old one for the sidecar to hand out.
        if bump_dir_exists:
            (dest_dir / "ca.crt").unlink(missing_ok=True)
        return True
    if not bump_dir_exists:
        os.mkdir(dest_dir, 0o755)
        os.chmod(dest_dir, 0o755)
    tmp = dest_dir / ".sync.ca.crt"
    _write_new(tmp, bump)
    os.chmod(tmp, 0o444)
    crl.atomic_replace(tmp, dest_dir / "ca.crt")
    return True


PUBLIC_BUMP_DIRNAME = "tls-bump"


def _read_bump_ca_certificate(certs_dir: Path) -> bytes | None:
    """certs/tls-bump/ca.crt, certificates only, reached without following a link in the folder
    or the file. None when this box has no interception CA file (or it is empty)."""
    label = "certs/tls-bump/ca.crt"
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        dfd = os.open(certs_dir / "tls-bump", os.O_RDONLY | os.O_DIRECTORY | nofollow)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise UnsafeSourceError(f"certs/tls-bump is a link, not a folder or unreadable: refused ({_reason(e)})") from e
    try:
        try:
            fd = os.open("ca.crt", os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
        except FileNotFoundError:
            return None
        except OSError as e:
            raise UnsafeSourceError(f"{label} is a link or cannot be read without following one: refused") from e
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise UnsafeSourceError(f"{label} is not a regular file: refused")
            with os.fdopen(os.dup(fd), "rb") as f:
                data = f.read()
        finally:
            os.close(fd)
    finally:
        os.close(dfd)
    if not data.strip():
        return None
    return _require_certificates(data, label)


def _public_bump_dir_exists(public: Path) -> bool:
    """certs/public/tls-bump is a real folder (True) or missing (False); a link or anything else
    there is refused before the first write."""
    try:
        st = os.lstat(public / PUBLIC_BUMP_DIRNAME)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        raise UnsafeSourceError("certs/public/tls-bump is a link or not a folder: refused")
    return True


def _request_root_step(*, ca_cert: Path, event: str) -> None:
    """Ask the host's root-side step (amastan-ca-activated.path) to bring Goblin and HAProxy to
    the live CA. The step reads nothing from this file: it only sees that it changed."""
    marker = _stage_dir(ca_cert) / ACTIVATION_MARKER
    body = {
        "event": event,
        "fingerprint_sha256": fingerprint_sha256(load_pem_cert(ca_cert)),
        "at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    _atomic_write_text(marker, json.dumps(body), mode=0o644)


def _forget_old_key(stage: Path) -> str:
    """No old CA private key is kept after a completed activation (CTO ruling 23), nor the old
    :8443 key, nor the old tls-bump key. The old CA certificate (public) stays in the backup.
    Returns "" or what could not be removed (round 2: the confirm reports it; the next start
    tries again)."""
    failed = []
    for name, label in (
        ("ca.key", "old CA key"),
        (SIDECAR_8443, "old :8443 key"),
        ("tls-bump.ca.key", "old tls-bump CA key"),
    ):
        try:
            (stage / "backup" / name).unlink(missing_ok=True)
        except OSError as e:
            LOG.error("could not remove backup/%s after the activation: %s", name, _reason(e))
            failed.append(f"{label} not removed ({_reason(e)})")
    return "; ".join(failed)


def confirm_ca_rotation(*, ca_cert: Path, ca_key: Path) -> dict[str, Any]:
    """Atomically promote staged CA; caller should force leaf rotate afterward."""
    try:
        from scripts.runtime import cert_rotation_lib as crl
    except ImportError:
        import cert_rotation_lib as crl  # type: ignore

    recover_interrupted_activation(ca_cert=ca_cert, ca_key=ca_key)
    stage = _stage_dir(ca_cert)
    new_crt = stage / "ca.crt.new"
    new_key = stage / "ca.key.new"
    if not new_crt.is_file() or not new_key.is_file():
        raise FileNotFoundError("No staged CA; call start first")

    # W2-PF3 round 2: everything the activation writes is checked, and the TLS bump's copy staged,
    # before the live CA changes. A folder the certificate manager cannot write used to fail
    # after the promotion: new CA live, bump and Envoy copies old, the staged CA gone (no retry,
    # no abort). Now it is a CaActivationError (the console shows it) and nothing changed.
    certs_dir = ca_cert.parent
    _require_writable(certs_dir, "the certificate folder (certs)")
    _require_writable(certs_dir / "envoy", "Envoy's certificate folder (certs/envoy)")
    _require_writable(certs_dir / "public", "the sidecar's certificate copy (certs/public)")
    p8443 = certs_dir / SIDECAR_8443
    # W2-PF11 round 3: every destination under certs/ is checked before any change — a link or
    # non-regular file where a file is expected is UnsafeSourceError (no write-through into
    # certs/public). Writes then go via _write_new (O_EXCL|O_NOFOLLOW) + rename; :8443 stays
    # in place but still refuses a link. Checked before reading state.json so a planted link
    # there cannot be followed for the fingerprint check either.
    public = certs_dir / "public"
    envoy = certs_dir / "envoy"
    bump = certs_dir / "tls-bump"
    backup = stage / "backup"
    _require_dest_dir(stage, f"certs/{STAGE_DIRNAME}")
    _require_dest_dir(backup, f"certs/{STAGE_DIRNAME}/backup")
    _require_dest_dir(public, "certs/public")
    _require_dest_dir(envoy, "certs/envoy")
    if os.path.lexists(bump):
        _require_dest_dir(bump, "certs/tls-bump")
    for label, path in (
        ("certs/ca.crt", ca_cert),
        ("certs/ca.key", ca_key),
        (f"certs/{SIDECAR_8443}", p8443),
        (f"certs/{STAGE_DIRNAME}/ca.crt.promote", stage / "ca.crt.promote"),
        (f"certs/{STAGE_DIRNAME}/ca.key.promote", stage / "ca.key.promote"),
        (f"certs/{STAGE_DIRNAME}/backup/ca.crt", backup / "ca.crt"),
        (f"certs/{STAGE_DIRNAME}/backup/ca.key", backup / "ca.key"),
        (f"certs/{STAGE_DIRNAME}/backup/{SIDECAR_8443}", backup / SIDECAR_8443),
        (f"certs/{STAGE_DIRNAME}/state.json", stage / "state.json"),
        (f"certs/{STAGE_DIRNAME}/{ACTIVATION_MARKER}", stage / ACTIVATION_MARKER),
        ("certs/public/ca.crt", public / "ca.crt"),
        ("certs/public/server.crt", public / "server.crt"),
        ("certs/public/.sync.ca.crt", public / ".sync.ca.crt"),
        ("certs/public/.sync.server.crt", public / ".sync.server.crt"),
        ("certs/envoy/server.key", envoy / "server.key"),
        ("certs/envoy/server.crt", envoy / "server.crt"),
        ("certs/envoy/ca.crt", envoy / "ca.crt"),
        ("certs/envoy/.sync.server.key", envoy / ".sync.server.key"),
        ("certs/envoy/.sync.server.crt", envoy / ".sync.server.crt"),
        ("certs/envoy/.sync.ca.crt", envoy / ".sync.ca.crt"),
        ("certs/tls-bump/ca.key", bump / "ca.key"),
        ("certs/tls-bump/ca.crt", bump / "ca.crt"),
        ("certs/tls-bump/.sync.ca.key", bump / ".sync.ca.key"),
        ("certs/tls-bump/.sync.ca.crt", bump / ".sync.ca.crt"),
    ):
        if path == p8443 and not os.path.lexists(path):
            continue
        if path.parent == bump and not os.path.lexists(bump):
            continue
        _require_dest_file(path, label)
    if os.path.lexists(p8443) and not os.access(p8443, os.W_OK):
        raise CaActivationError(
            "cannot rewrite the device control plane certificate (certs/sidecar-8443.pem): CA not "
            "activated; restart the appliance stack (it gives the file to the certificate manager), "
            "then confirm again"
        )

    state = rotation_state(ca_cert)
    expected_fp = state.get("fingerprint_sha256")
    if expected_fp:
        actual_fp = fingerprint_sha256(load_pem_cert(new_crt))
        if actual_fp.upper() != str(expected_fp).upper():
            raise ValueError(
                f"Staged CA fingerprint mismatch: state {expected_fp!r} vs file {actual_fp!r}"
            )

    # W2-PF11 round 2: what the activation will publish from certs/ is checked now, before any
    # change (and again where it is copied): a link or a key where certificates go fails here.
    try:
        _require_certificates(_read_regular(certs_dir / "server.crt", "certs/server.crt"), "certs/server.crt")
    except FileNotFoundError:
        pass
    try:
        _require_private_key(
            _read_regular(certs_dir / "server.key", "certs/server.key"), "certs/server.key",
            not_this=_read_regular(ca_key, "certs/ca.key"),
        )
    except FileNotFoundError:
        pass
    _require_certificates(_read_regular(new_crt, "the staged CA certificate"), "the staged CA certificate")
    _require_private_key(_read_regular(new_key, "the staged CA key"), "the staged CA key")
    # Legacy shared bump: copy the new appliance CA into tls-bump (today's behaviour).
    # Dual-CA transition: when an interception CA was staged (legacy → split), publish that.
    # Already-split box with no staged interception: prepare_tls_bump_ca_copy returns None
    # (tls_bump_has_independent_interception_ca) — tls-bump/ is left byte-identical.
    inter_new_crt = staged_interception_ca_path(ca_cert)
    inter_new_key = staged_interception_key_path(ca_cert)
    if inter_new_crt.is_file() and inter_new_key.is_file() and bump.is_dir():
        bump_dir = prepare_tls_bump_from_paths(
            bump_dir=bump, ca_crt_src=inter_new_crt, ca_key_src=inter_new_key
        )
    else:
        bump_dir = prepare_tls_bump_ca_copy(
            certs_dir=certs_dir, ca_crt_src=new_crt, ca_key_src=new_key
        )
    try:
        _require_dest_dir(backup, f"certs/{STAGE_DIRNAME}/backup")
        if not os.path.lexists(backup):
            backup.mkdir(exist_ok=True)
            _require_dest_dir(backup, f"certs/{STAGE_DIRNAME}/backup")
        if not ca_cert.is_symlink() and ca_cert.is_file():
            _write_new(backup / "ca.crt", _read_regular(ca_cert, "certs/ca.crt"))
        if not ca_key.is_symlink() and ca_key.is_file():
            _write_new(backup / "ca.key", _read_regular(ca_key, "certs/ca.key"))
        # Keep the pre-activation tls-bump pair so a failed split publish can be undone
        # without overwriting an independent interception CA with the appliance CA.
        try:
            bump_has_pair = (
                bump.is_dir() and (bump / "ca.crt").is_file() and (bump / "ca.key").is_file()
            )
        except OSError as e:
            raise _tls_bump_unreadable_activation_error(e) from e
        if bump_has_pair:
            try:
                _write_new(
                    backup / "tls-bump.ca.crt",
                    _read_regular(bump / "ca.crt", "certs/tls-bump/ca.crt"),
                )
                _write_new(
                    backup / "tls-bump.ca.key",
                    _read_regular(bump / "ca.key", "certs/tls-bump/ca.key"),
                )
            except UnsafeSourceError:
                pass
            except OSError as e:
                raise _tls_bump_unreadable_activation_error(e) from e
        _require_dest_file(backup / SIDECAR_8443, f"certs/{STAGE_DIRNAME}/backup/{SIDECAR_8443}")
        (backup / SIDECAR_8443).unlink(missing_ok=True)
        if not p8443.is_symlink() and p8443.is_file():
            _write_new(backup / SIDECAR_8443, _read_regular(p8443, "certs/sidecar-8443.pem"))

        # Stage copies then atomic_replace onto live paths (same filesystem).
        # W2-PF11 round 3: never Path.write_bytes (follows a planted destination link).
        promote_crt = stage / "ca.crt.promote"
        promote_key = stage / "ca.key.promote"
        _write_new(promote_crt, _read_regular(new_crt, "the staged CA certificate"))
        _write_new(promote_key, _read_regular(new_key, "the staged CA key"))
        os.chmod(promote_key, 0o600)
    except BaseException:
        if bump_dir is not None:
            _discard_tls_bump_stage(bump_dir)
        raise
    # W2-PF3 round 3: the tail is a transaction. A journal entry ("activating") is written
    # before the live CA changes; the bump's copy and Envoy's copy are published and the
    # "activated" state written before the staged CA is removed. Any failure in it puts the
    # previous CA back at once (live pair, bump copy, Envoy copy; state pending_confirm, staged CA
    # kept) and raises CaActivationError. A kill in it leaves the journal entry: the next start of
    # the certificate manager, or its next confirm/abort/start, puts the previous CA back the same
    # way (recover_interrupted_activation). So the box is fully old or fully new.
    pending = {k: v for k, v in state.items() if k != "timeout_no_admin_action"}
    new_fp = fingerprint_sha256(load_pem_cert(new_crt))
    try:
        _atomic_write_text(
            stage / "state.json",
            json.dumps({"status": "activating", "fingerprint_sha256": new_fp, "pending": pending}),
        )
    except Exception as e:
        if bump_dir is not None:
            _discard_tls_bump_stage(bump_dir)
        raise CaActivationError(f"cannot record the activation ({_reason(e)}): CA not activated") from e
    try:
        crl.atomic_replace(promote_crt, ca_cert)
        crl.atomic_replace(promote_key, ca_key)
        os.chmod(ca_key, 0o600)
        if bump_dir is not None:
            publish_tls_bump_ca_copy(bump_dir)
        sync_public_copy(certs_dir=certs_dir)
        if p8443.is_file():
            old_pem = _read_regular(p8443, "certs/sidecar-8443.pem").decode("utf-8")
            _write_in_place(p8443, _issue_sidecar_8443(old_pem=old_pem, ca_cert=ca_cert, ca_key=ca_key))
        sync_envoy_certs_copy(certs_dir=certs_dir)
        meta = {
            "status": "activated",
            "message": "New CA active. Force leaf rotation and re-push agents.",
            "fingerprint_sha256": fingerprint_sha256(load_pem_cert(ca_cert)),
        }
        _atomic_write_text(stage / "state.json", json.dumps(meta))
    except Exception as e:
        LOG.exception("CA activation failed after the live CA was replaced; putting the previous CA back")
        try:
            _roll_back_activation(ca_cert=ca_cert, ca_key=ca_key)
        except Exception as e2:
            LOG.exception("putting the previous CA back failed")
            raise CaActivationError(
                f"CA activation failed ({_reason(e)}) and putting the previous CA back failed too "
                f"({_reason(e2)}). The certificate manager tries again at its next start; do not push "
                "the new CA to agents"
            ) from e2
        raise CaActivationError(
            f"CA activation failed ({_reason(e)}): CA not activated, the previous CA is back and the "
            "new CA is still staged; fix the cause, then confirm again or abort"
        ) from e
    new_crt.unlink(missing_ok=True)
    new_key.unlink(missing_ok=True)
    inter_new_crt.unlink(missing_ok=True)
    inter_new_key.unlink(missing_ok=True)
    kept = _forget_old_key(stage)
    meta["old_key_removed"] = not kept
    if kept:
        meta["old_key_error"] = (
            f"New CA active, but {kept} in certs/.ca-rotate/backup; the certificate manager tries again "
            "at its next start"
        )
    try:
        _request_root_step(ca_cert=ca_cert, event="ca_activated")
    except Exception:
        # The stack start does the same check; the next start mends what this would have.
        LOG.exception("could not ask the host to restart Goblin and reload HAProxy")
    LOG.info("Activated staged CA at %s", ca_cert)
    return meta


def _roll_back_activation(*, ca_cert: Path, ca_key: Path) -> None:
    """Put the CA from before the activation back: live pair from the confirm's backup, then
    the bump's and Envoy's copies from it, then the pending state from the journal (last: a
    kill on the way leaves the journal, and the next recovery does it all again)."""
    try:
        from scripts.runtime import cert_rotation_lib as crl
    except ImportError:
        import cert_rotation_lib as crl  # type: ignore

    stage = _stage_dir(ca_cert)
    journal = json.loads((stage / "state.json").read_text(encoding="utf-8"))
    backup = stage / "backup"
    for name, live, mode in (("ca.crt", ca_cert, 0o644), ("ca.key", ca_key, 0o600)):
        tmp = stage / f"{name}.restore"
        _write_new(tmp, _read_regular(backup / name, f"backup/{name}"))
        os.chmod(tmp, mode)
        crl.atomic_replace(tmp, live)
    bump = ca_cert.parent / "tls-bump"
    bump_bak_crt, bump_bak_key = backup / "tls-bump.ca.crt", backup / "tls-bump.ca.key"
    if bump.is_dir() and bump_bak_crt.is_file() and bump_bak_key.is_file():
        try:
            publish_tls_bump_ca_copy(
                prepare_tls_bump_from_paths(
                    bump_dir=bump, ca_crt_src=bump_bak_crt, ca_key_src=bump_bak_key
                )
            )
        except Exception as e:
            LOG.error("tls-bump not restored from backup during the rollback: %s", e)
    else:
        sync_tls_bump_ca_copy(ca_cert=ca_cert, ca_key=ca_key)
    # A source refused here (a link, a key where certificates go) was refused on the way in too,
    # so that copy was not changed: the rollback goes on.
    try:
        sync_public_copy(certs_dir=ca_cert.parent)
    except UnsafeSourceError as e:
        LOG.error("public copy not refreshed during the rollback: %s", e)
    old_8443 = backup / SIDECAR_8443
    p8443 = ca_cert.parent / SIDECAR_8443
    if old_8443.is_file() and p8443.is_file() and not p8443.is_symlink():
        _write_in_place(p8443, _read_regular(old_8443, "backup/sidecar-8443.pem"))
    try:
        sync_envoy_certs_copy(certs_dir=ca_cert.parent)
    except UnsafeSourceError as e:
        LOG.error("Envoy copy not refreshed during the rollback: %s", e)
    pending = journal.get("pending") or {"status": "pending_confirm"}
    pending["status"] = "pending_confirm"
    _atomic_write_text(stage / "state.json", json.dumps(pending))
    try:
        # HAProxy may have been reloaded in between: the host checks again.
        _request_root_step(ca_cert=ca_cert, event="ca_rolled_back")
    except Exception:
        LOG.exception("could not ask the host to check Goblin and HAProxy after the rollback")
    LOG.warning("Previous CA put back at %s; the new CA stays staged (pending confirm)", ca_cert)


def recover_interrupted_activation(*, ca_cert: Path, ca_key: Path) -> bool:
    """An activation killed in its tail left the journal entry "activating": put the previous
    CA back (the certificate manager's start, and every confirm/abort/start, call this first).
    True when something was put back."""
    state_path = ca_cert.parent / STAGE_DIRNAME / "state.json"
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if isinstance(data, dict) and data.get("status") == "activated":
        # Killed after the activation was complete: drop the old key it kept for a rollback, and
        # ask the host again if the request for this CA was not written.
        stage = ca_cert.parent / STAGE_DIRNAME
        _forget_old_key(stage)
        try:
            asked = json.loads((stage / ACTIVATION_MARKER).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            asked = {}
        if not isinstance(asked, dict) or asked.get("fingerprint_sha256") != data.get("fingerprint_sha256"):
            try:
                _request_root_step(ca_cert=ca_cert, event="ca_activated")
            except Exception:
                LOG.exception("could not ask the host to restart Goblin and reload HAProxy")
        return False
    if not isinstance(data, dict) or data.get("status") != "activating":
        return False
    LOG.error("A CA activation was interrupted; putting the previous CA back")
    _roll_back_activation(ca_cert=ca_cert, ca_key=ca_key)
    return True


def abort_ca_rotation(*, ca_cert: Path, ca_key: Path | None = None) -> dict[str, Any]:
    """Discard staged CA. Live ca.crt/ca.key unchanged. Keep .ca-rotate/backup/."""
    recover_interrupted_activation(ca_cert=ca_cert, ca_key=ca_key or ca_cert.parent / "ca.key")
    stage = ca_cert.parent / STAGE_DIRNAME
    new_crt = stage / "ca.crt.new"
    new_key = stage / "ca.key.new"
    pending = False
    if stage.is_dir():
        state = rotation_state(ca_cert)
        pending = (
            state.get("status") == "pending_confirm"
            or new_crt.is_file()
            or new_key.is_file()
        )
    if not pending:
        raise FileNotFoundError("No staged CA to abort")
    backup = stage / "backup"
    backup_present = (backup / "ca.key").is_file() or (backup / "ca.crt").is_file()
    for name in (
        "ca.crt.new",
        "ca.key.new",
        "ca.crt.promote",
        "ca.key.promote",
        "interception.crt.new",
        "interception.key.new",
        "state.json",
    ):
        (stage / name).unlink(missing_ok=True)
    meta = {
        "status": "idle",
        "message": "Staged CA discarded. Live CA unchanged. Previous confirm backup kept.",
        "backup_present": backup_present,
        "aborted": True,
    }
    LOG.info("Aborted staged CA under %s backup_present=%s", stage, backup_present)
    return meta


def rotation_state(ca_cert: Path) -> dict[str, Any]:
    state_path = _stage_dir(ca_cert) / "state.json"
    if not state_path.is_file():
        return {"status": "idle"}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception:
        return {"status": "unknown"}
    if data.get("status") == "pending_confirm":
        staged = staged_ca_path(ca_cert)
        if staged.is_file():
            try:
                info = cert_meta(staged)
                data.setdefault("fingerprint_sha256", info.get("fingerprint_sha256"))
                data.setdefault("subject_cn", info.get("subject_cn"))
                data.setdefault("not_after", info.get("not_after"))
                if "subject" not in data:
                    data["subject"] = load_pem_cert(staged).subject.rfc4514_string()
            except Exception:
                LOG.debug("Could not refresh staged CA meta", exc_info=True)
        data["timeout_no_admin_action"] = timeout_no_admin_action(data, ca_cert)
    else:
        data.pop("timeout_no_admin_action", None)
    return data


def staged_ca_pem(ca_cert: Path) -> str:
    path = staged_ca_path(ca_cert)
    if not path.is_file():
        raise FileNotFoundError("No staged CA certificate")
    from .ca_store import ca_pem_only

    return ca_pem_only(path)


def staged_interception_ca_pem(ca_cert: Path) -> str:
    path = staged_interception_ca_path(ca_cert)
    if not path.is_file():
        raise FileNotFoundError("No staged interception CA certificate")
    from .ca_store import ca_pem_only

    return ca_pem_only(path)
