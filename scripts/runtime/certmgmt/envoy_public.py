"""Populate certs/envoy/ with exactly three public TLS files for Envoy bind mounts."""

from __future__ import annotations

import logging
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

LOG = logging.getLogger("certmgmt.envoy_public")

ENVOY_ALLOWLIST = frozenset({"server.crt", "server.key", "ca.crt"})

class EnvoyDirectoryError(Exception):
    """certs/envoy is not a safe real directory under the certificate tree."""


def _require_non_empty_path(path: Path, label: str) -> Path:
    if not str(path).strip():
        LOG.error("%s path is empty", label)
        raise EnvoyDirectoryError(f"{label} path is empty")
    return path


def validate_envoy_mountpoint(certs_dir: Path) -> Path:
    """Refuse unless certs/envoy is missing or a real directory under certs_dir."""
    certs_dir = _require_non_empty_path(certs_dir, "certificate directory")
    if not certs_dir.is_dir():
        LOG.error("certificate directory is not a directory: %s", certs_dir)
        raise EnvoyDirectoryError("certificate directory is not a directory")

    envoy_dir = _require_non_empty_path(certs_dir / "envoy", "certs/envoy")
    if envoy_dir.name != "envoy":
        LOG.error("unexpected envoy path layout: %s", envoy_dir)
        raise EnvoyDirectoryError("certs/envoy path must end in /certs/envoy")
    if envoy_dir.parent != certs_dir:
        LOG.error("certs/envoy is not a direct child of the certificate directory")
        raise EnvoyDirectoryError("certs/envoy must sit directly under the certificate directory")

    if not os.path.lexists(envoy_dir):
        return envoy_dir

    st = os.lstat(envoy_dir)
    if stat.S_ISLNK(st.st_mode):
        LOG.error("certs/envoy is a symlink: %s", envoy_dir)
        raise EnvoyDirectoryError(
            "certs/envoy is a symlink; remove it and use a real directory"
        )
    if not stat.S_ISDIR(st.st_mode):
        LOG.error("certs/envoy exists but is not a directory: %s", envoy_dir)
        raise EnvoyDirectoryError("certs/envoy exists but is not a directory")
    return envoy_dir


def ensure_envoy_mountpoint(certs_dir: Path) -> Path:
    """Create certs/envoy when missing; never follow or write through a symlink."""
    envoy_dir = validate_envoy_mountpoint(certs_dir)
    if not os.path.lexists(envoy_dir):
        os.mkdir(envoy_dir, mode=0o755)
        envoy_dir = validate_envoy_mountpoint(certs_dir)
    return envoy_dir


def envoy_directory_report(certs_dir: Path) -> dict[str, Any]:
    """What certs/envoy holds, by file name only: for the console's "incomplete folder" warning.

    The console's sidecar does not see this folder (its /certs is the public copy, without the
    leaf key), so the certificate manager, which keeps the folder, says what is in it.
    Read-only: lstat only, no file is opened, nothing is created or pruned.

    ``state``: ``complete`` (the three files are there, regular and not empty), ``incomplete``
    (``missing`` names what is absent or empty; ``folder`` is False when certs/envoy itself is
    not a real directory) or ``unknown`` (the folder could not be read: ``reason``).
    """
    names = sorted(ENVOY_ALLOWLIST)
    envoy_dir = Path(certs_dir) / "envoy"
    try:
        try:
            folder = stat.S_ISDIR(os.lstat(envoy_dir).st_mode)
        except FileNotFoundError:
            folder = False
        if not folder:
            return {"state": "incomplete", "folder": False, "missing": names}
        missing: list[str] = []
        for name in names:
            try:
                st = os.lstat(envoy_dir / name)
            except FileNotFoundError:
                missing.append(name)
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
                missing.append(name)
    except OSError as exc:
        return {"state": "unknown", "missing": [], "reason": type(exc).__name__}
    return {"state": "incomplete" if missing else "complete", "folder": True, "missing": missing}


def _is_private_key_material(data: bytes) -> bool:
    head = data[:512]
    return (
        b"BEGIN PRIVATE KEY" in head
        or b"BEGIN RSA PRIVATE KEY" in head
        or b"BEGIN EC PRIVATE KEY" in head
    )


def _matches_ca_key(path: Path, ca_key: Path | None) -> bool:
    if not ca_key or not ca_key.is_file() or not path.is_file():
        return False
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            return False
        if st.st_size != ca_key.stat().st_size:
            return False
        with open(path, "rb") as fh:
            return fh.read() == ca_key.read_bytes()
    except OSError:
        return False


def _read_file_bytes_nofollow(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(fd, "rb") as fh:
            return fh.read()
    except Exception:
        os.close(fd)
        raise


_NOFOLLOW_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_NOFOLLOW_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)


def _read_at_nofollow(dir_fd: int, name: str) -> tuple[bytes, os.stat_result] | None:
    """A regular file NAME in DIR_FD, never through a link: (bytes, stat) or None."""
    try:
        fd = os.open(name, _NOFOLLOW_READ, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        with os.fdopen(os.dup(fd), "rb") as fh:
            return fh.read(), st
    finally:
        os.close(fd)


def _prune_fd(efd: int, ca_key_bytes: bytes | None) -> None:
    """Remove from the open certs/envoy folder every entry that is not an allowlisted regular
    file. W2-PF3 round 3: by the folder's handle (dir_fd), so a folder swapped for a link
    meanwhile cannot make this remove anything elsewhere."""
    for name in os.listdir(efd):
        if name in (".", ".."):
            continue
        st = os.stat(name, dir_fd=efd, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode):
            LOG.error("Removing symlink from certs/envoy: %s", name)
            os.unlink(name, dir_fd=efd)
            continue
        if stat.S_ISDIR(st.st_mode):
            LOG.error("Removing subdirectory from certs/envoy: %s", name)
            shutil.rmtree(name, dir_fd=efd)
            continue
        got = _read_at_nofollow(efd, name)
        data = got[0] if got else b""
        if name not in ENVOY_ALLOWLIST or not stat.S_ISREG(st.st_mode):
            if name == "ca.key" or _is_private_key_material(data):
                LOG.error("Removing private key from certs/envoy: %s", name)
            else:
                LOG.error("Removing disallowed file from certs/envoy: %s", name)
            os.unlink(name, dir_fd=efd)
            continue
        if name != "server.key":
            if _is_private_key_material(data):
                LOG.error("Removing private-key PEM masquerading in certs/envoy: %s", name)
                os.unlink(name, dir_fd=efd)
                continue
            if ca_key_bytes and data == ca_key_bytes:
                LOG.error("Removing CA private key material from certs/envoy: %s", name)
                os.unlink(name, dir_fd=efd)


def _ca_key_bytes(ca_key: Path | None) -> bytes | None:
    if not ca_key:
        return None
    try:
        cfd = os.open(ca_key.parent, _NOFOLLOW_DIR)
    except OSError:
        return None
    try:
        got = _read_at_nofollow(cfd, ca_key.name)
    finally:
        os.close(cfd)
    return got[0] if got and got[0] else None


def prune_envoy_directory(
    envoy_dir: Path, *, ca_key: Path | None = None, certs_dir: Path | None = None
) -> None:
    """Remove any entry under envoy_dir that is not an allowlisted regular file."""
    if certs_dir is not None:
        envoy_dir = validate_envoy_mountpoint(certs_dir)
    elif os.path.islink(envoy_dir):
        LOG.error("certs/envoy is a symlink: %s", envoy_dir)
        raise EnvoyDirectoryError(
            "certs/envoy is a symlink; remove it and use a real directory"
        )

    if not os.path.isdir(envoy_dir):
        return
    try:
        efd = os.open(envoy_dir, _NOFOLLOW_DIR)
    except OSError as e:
        raise EnvoyDirectoryError(
            "certs/envoy is a symlink or not a directory; remove it and use a real directory"
        ) from e
    try:
        _prune_fd(efd, _ca_key_bytes(ca_key))
    finally:
        os.close(efd)


def _refuse_world_writable_dir(path: Path) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise EnvoyDirectoryError("certs/envoy is a symlink")
    mode = st.st_mode
    if mode & stat.S_IWGRP or mode & stat.S_IWOTH:
        raise PermissionError(
            f"certs/envoy is group- or world-writable (mode {mode & 0o777:#o}); fix before stack up"
        )


def _copy_mode_from_source(src: Path, dst: Path) -> None:
    """Copy owner/mode from src; server.key is never world-readable."""
    try:
        shutil.copystat(src, dst, follow_symlinks=False)
    except OSError:
        pass
    mode = os.lstat(src).st_mode & 0o777
    if src.name == "server.key":
        mode &= ~0o004
    os.chmod(dst, mode)


def _tighten_envoy_dir_mode(envoy_dir: Path, certs_dir: Path) -> None:
    """Ensure certs/envoy permission bits are not wider than certs/."""
    src = os.lstat(certs_dir).st_mode & 0o777
    cur = os.lstat(envoy_dir).st_mode & 0o777
    tightened = (cur & 0o700) | (cur & src & 0o077)
    if tightened != cur:
        os.chmod(envoy_dir, tightened)


def _remove_if_symlink(path: Path) -> None:
    if os.path.islink(path):
        os.unlink(path)


def stage_envoy_file(src: Path, envoy_dir: Path, stage_name: str) -> Path:
    """Stage under envoy_dir without following symlinks at the destination."""
    _remove_if_symlink(envoy_dir / stage_name)
    return _safe_install_file(src, envoy_dir, stage_name)


def stage_envoy_data(data: bytes, mode: int, envoy_dir: Path, stage_name: str) -> Path:
    """W2-PF11 round 2/3: stage DATA (already read without following a link, and checked) under
    envoy_dir as STAGE_NAME: a new file written and moded through its own handle, then renamed.
    A link or non-regular file already at STAGE_NAME is refused (never written through)."""
    dst = envoy_dir / stage_name
    if os.path.lexists(dst):
        st = os.lstat(dst)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise EnvoyDirectoryError(
                f"certs/envoy/{stage_name} is a link or not a regular file: refused"
            )
        dst.unlink()
    fd, tmp_path = tempfile.mkstemp(prefix=f".envoy-prep.{stage_name}.", dir=envoy_dir)
    tmp = Path(tmp_path)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
        if os.path.lexists(dst):
            st = os.lstat(dst)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise EnvoyDirectoryError(
                    f"certs/envoy/{stage_name} is a link or not a regular file: refused"
                )
        os.replace(tmp, dst)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dst


def _safe_install_file(src: Path, envoy_dir: Path, name: str) -> Path:
    """Write name under envoy_dir without following symlinks at the destination."""
    dst = envoy_dir / name
    _remove_if_symlink(dst)
    if os.path.lexists(dst):
        st = os.lstat(dst)
        if not stat.S_ISREG(st.st_mode):
            LOG.error("certs/envoy/%s is not a regular file", name)
            raise EnvoyDirectoryError(f"certs/envoy/{name} is not a regular file")

    fd, tmp_path = tempfile.mkstemp(prefix=f".envoy-prep.{name}.", dir=envoy_dir)
    os.close(fd)
    tmp = Path(tmp_path)
    try:
        shutil.copyfile(src, tmp)
        _copy_mode_from_source(src, tmp)
        os.replace(tmp, dst)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    return dst


def _install_at(efd: int, name: str, data: bytes, mode: int) -> None:
    """A new file in the open certs/envoy folder, written and moded through its own handle
    (never reopened by name), then renamed over NAME (a rename replaces a link, never follows)."""
    tmp = f".envoy-prep.{name}.{os.urandom(6).hex()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp, flags, 0o600, dir_fd=efd)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
        os.replace(tmp, name, src_dir_fd=efd, dst_dir_fd=efd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=efd)
        except OSError:
            pass
        raise


def prepare_envoy_directory(certs_dir: Path) -> None:
    """Stack-prepare: strict trio under certs/envoy/.

    W2-PF3 round 3: this runs as root at stack start while the certificate manager (uid 10004),
    which owns certs/, may be running. Every read, write, mode change and removal goes through
    open handles taken without following links: a source that is a link is refused (it could
    point at a host file), and nothing is changed by name in a folder that could have been
    swapped for a link."""
    validate_envoy_mountpoint(certs_dir)
    try:
        cfd = os.open(certs_dir, _NOFOLLOW_DIR)
    except OSError as e:
        raise EnvoyDirectoryError(f"certificate directory cannot be opened without following links: {e.strerror}") from e
    try:
        sources: dict[str, tuple[bytes, int]] = {}
        for name in sorted(ENVOY_ALLOWLIST):
            try:
                st = os.stat(name, dir_fd=cfd, follow_symlinks=False)
            except FileNotFoundError:
                raise FileNotFoundError(f"Envoy TLS source missing or empty: certs/{name}") from None
            if stat.S_ISLNK(st.st_mode):
                raise EnvoyDirectoryError(f"Envoy TLS source certs/{name} is a symbolic link: refused")
            got = _read_at_nofollow(cfd, name)
            if not got or not got[0]:
                raise FileNotFoundError(f"Envoy TLS source missing or empty: certs/{name}")
            mode = stat.S_IMODE(got[1].st_mode) & 0o777
            if name == "server.key":
                mode &= ~0o004
            sources[name] = (got[0], mode)
        ca_key = _read_at_nofollow(cfd, "ca.key")
        ca_key_bytes = ca_key[0] if ca_key and ca_key[0] else None

        try:
            os.mkdir("envoy", 0o755, dir_fd=cfd)
        except FileExistsError:
            pass
        try:
            efd = os.open("envoy", _NOFOLLOW_DIR, dir_fd=cfd)
        except OSError as e:
            raise EnvoyDirectoryError(
                "certs/envoy is a symlink or not a directory; remove it and use a real directory"
            ) from e
        try:
            certs_mode = stat.S_IMODE(os.fstat(cfd).st_mode) & 0o777
            cur = stat.S_IMODE(os.fstat(efd).st_mode) & 0o777
            tightened = (cur & 0o700) | (cur & certs_mode & 0o077)
            if tightened != cur:
                os.fchmod(efd, tightened)
            if tightened & (stat.S_IWGRP | stat.S_IWOTH):
                raise PermissionError(
                    f"certs/envoy is group- or world-writable (mode {tightened:#o}); fix before stack up"
                )
            _prune_fd(efd, ca_key_bytes)
            for name in sorted(ENVOY_ALLOWLIST):
                data, mode = sources[name]
                _install_at(efd, name, data, mode)
            _prune_fd(efd, ca_key_bytes)
        finally:
            os.close(efd)
    finally:
        os.close(cfd)
    LOG.info("Prepared certs/envoy with %s", ",".join(sorted(ENVOY_ALLOWLIST)))
