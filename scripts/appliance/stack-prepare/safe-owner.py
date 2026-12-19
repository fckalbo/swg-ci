#!/usr/bin/env python3
"""Owners, modes and copies that root sets at stack start in folders a container can write
(W2-PF3 round 3). Stdlib only. Called by lib-stack-prepare.sh.

A container (the certificate manager, uid 10004, owns certs/) may be running while the stack
starts, and can put a symbolic link (or a fifo, a device) where root is about to change an owner
or a mode, or copy a key. Root must then never act on what the link points to. So:

- every path is reached from BASE one component at a time, each folder opened with O_NOFOLLOW
  (a link anywhere on the way is refused, not followed);
- the last component is looked at without following (lstat): a link, or anything but a regular
  file or a folder, is refused; then it is opened with O_NOFOLLOW and must be the same object;
- the mode is set on that open file (fchmod) and the owner through it: `chown` on
  /proc/self/fd/N, which reaches exactly the opened file whatever the name points to by then;
- a copy reads its source the same way and writes a new file (O_EXCL, 0600 from creation)
  in the destination folder by its open handle, sets owner and mode on it, then renames it over
  the old name (a rename replaces a link, never follows it).

Refused = one "ERROR: <path>: ..." line on stderr and exit 3; the caller stops that step.
copy-certs with more than certificates in the source = "ERROR: ..." and exit 4; nothing written.
Other failures (no permission when not root, ...) = "ERROR: ..." and exit 1.

    safe-owner.py set  BASE OWNER MODE REL...         OWNER uid:gid or -, MODE octal or -;
                                                       a REL that does not exist is skipped
    safe-owner.py dir  BASE REL OWNER MODE            create the folder if it is missing
    safe-owner.py copy BASE SRC_REL DIR_REL NAME OWNER MODE
    safe-owner.py copy-certs BASE SRC_REL DIR_REL NAME OWNER MODE
                                                      the same, only when SRC holds PEM certificates
                                                      and nothing else (certs/public: no key)
    safe-owner.py remove BASE DIR_REL NAME            remove that file (or link) if it is there
    safe-owner.py read BASE REL                       the bytes of a regular file, on stdout
"""
from __future__ import annotations

import base64
import binascii
import os
import re
import stat
import subprocess
import sys

NOFOLLOW_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
NOFOLLOW_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC


class Refused(Exception):
    """A link or a special file where root was to act: never acted on."""


class NotCertificates(Exception):
    """copy-certs: the source holds more than PEM certificates: nothing written (exit 4)."""


def _label(base_label: str, rel: str) -> str:
    return base_label if rel in ("", ".") else f"{base_label}/{rel}"


def _parts(rel: str) -> list[str]:
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise Refused("'..' in a path")
    return parts


def _open_base(base: str) -> int:
    try:
        return os.open(base, NOFOLLOW_DIR)
    except OSError as e:
        raise Refused(f"not a real folder ({e.strerror})") from e


def _open_dir_chain(base_fd: int, parts: list[str], label: str, create_last: bool = False) -> int:
    """Open folder BASE/parts... without following any link. Caller closes the result."""
    fd = os.dup(base_fd)
    try:
        for i, name in enumerate(parts):
            last = i == len(parts) - 1
            if last and create_last:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                raise
            if stat.S_ISLNK(st.st_mode):
                raise Refused("is a symbolic link")
            if not stat.S_ISDIR(st.st_mode):
                raise Refused("is not a folder")
            try:
                nfd = os.open(name, NOFOLLOW_DIR, dir_fd=fd)
            except OSError as e:
                raise Refused(f"cannot be opened as a folder without following links ({e.strerror})") from e
            if (os.fstat(nfd).st_dev, os.fstat(nfd).st_ino) != (st.st_dev, st.st_ino):
                os.close(nfd)
                raise Refused("changed while it was being opened")
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_entry(dir_fd: int, name: str) -> int:
    """Open NAME in DIR_FD: a regular file or a folder, never a link or anything else."""
    st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    if stat.S_ISLNK(st.st_mode):
        raise Refused("is a symbolic link")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise Refused("is not a regular file or a folder")
    try:
        fd = os.open(name, NOFOLLOW_FILE | (os.O_DIRECTORY if stat.S_ISDIR(st.st_mode) else 0), dir_fd=dir_fd)
    except OSError as e:
        raise Refused(f"cannot be opened without following links ({e.strerror})") from e
    fst = os.fstat(fd)
    if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino) or stat.S_IFMT(fst.st_mode) != stat.S_IFMT(st.st_mode):
        os.close(fd)
        raise Refused("changed while it was being opened")
    return fd


def _apply(fd: int, owner: str, mode: str) -> None:
    if owner != "-":
        # chown follows /proc/self/fd/N to the opened file itself (a "magic" link): no name is
        # looked up again, so a link swapped in by now is not followed.
        r = subprocess.run(
            ["chown", owner, f"/proc/self/fd/{fd}"], pass_fds=(fd,), capture_output=True, text=True
        )
        if r.returncode:
            raise OSError(1, (r.stderr.strip().splitlines() or ["chown failed"])[-1])
    if mode != "-":
        os.fchmod(fd, int(mode, 8))


def cmd_set(base: str, owner: str, mode: str, rels: list[str]) -> None:
    base_fd = _open_base(base)
    try:
        for rel in rels:
            parts = _parts(rel)
            label = _label(base, rel)
            try:
                if not parts:
                    _apply(base_fd, owner, mode)
                    continue
                dfd = _open_dir_chain(base_fd, parts[:-1], label)
                try:
                    try:
                        fd = _open_entry(dfd, parts[-1])
                    except FileNotFoundError:
                        continue
                    try:
                        _apply(fd, owner, mode)
                    finally:
                        os.close(fd)
                finally:
                    os.close(dfd)
            except FileNotFoundError:
                continue
            except Refused as e:
                raise Refused(f"{label}: {e}") from e
            except OSError as e:
                raise OSError(e.errno, f"{label}: {e.strerror}") from e
    finally:
        os.close(base_fd)


def cmd_dir(base: str, rel: str, owner: str, mode: str) -> None:
    base_fd = _open_base(base)
    label = _label(base, rel)
    try:
        fd = _open_dir_chain(base_fd, _parts(rel), label, create_last=True)
        try:
            _apply(fd, owner, mode)
        finally:
            os.close(fd)
    except Refused as e:
        raise Refused(f"{label}: {e}") from e
    finally:
        os.close(base_fd)


def _read(base_fd: int, base: str, src_rel: str) -> bytes:
    sparts = _parts(src_rel)
    if not sparts:
        raise Refused(f"{base}: is not a regular file")
    try:
        sdir = _open_dir_chain(base_fd, sparts[:-1], _label(base, src_rel))
        try:
            sfd = _open_entry(sdir, sparts[-1])
        finally:
            os.close(sdir)
    except Refused as e:
        raise Refused(f"{_label(base, src_rel)}: {e}") from e
    try:
        if not stat.S_ISREG(os.fstat(sfd).st_mode):
            raise Refused(f"{_label(base, src_rel)}: is not a regular file")
        with os.fdopen(os.dup(sfd), "rb") as f:
            return f.read()
    finally:
        os.close(sfd)


def cmd_read(base: str, rel: str) -> None:
    base_fd = _open_base(base)
    try:
        data = _read(base_fd, base, rel)
    finally:
        os.close(base_fd)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


_CERT_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def _require_certificates(data: bytes, label: str) -> None:
    """DATA holds PEM CERTIFICATE blocks and nothing else: the rule the certificate manager applies to
    certs/public (ca_lifecycle._require_certificates). After removing them only whitespace may
    remain, so a private key (any armour) or any other object is refused; each body is base64 DER."""
    blocks = list(_CERT_BLOCK.finditer(data))
    if not blocks or _CERT_BLOCK.sub(b"", data).strip():
        raise NotCertificates(f"{label}: does not hold only certificates (a private key or another object)")
    for m in blocks:
        try:
            der = base64.b64decode(b"".join(m.group(1).split()), validate=True)
        except (binascii.Error, ValueError) as e:
            raise NotCertificates(f"{label}: holds a certificate block that is not base64") from e
        if not der or der[0] != 0x30:
            raise NotCertificates(f"{label}: holds a certificate block that is not DER")


def cmd_copy(
    base: str, src_rel: str, dir_rel: str, name: str, owner: str, mode: str, certs_only: bool = False
) -> None:
    if "/" in name or name in ("", ".", ".."):
        raise Refused(f"bad file name {name!r}")
    base_fd = _open_base(base)
    try:
        data = _read(base_fd, base, src_rel)
        if certs_only:
            # Checked before the destination is touched: nothing is written when it is refused.
            _require_certificates(data, _label(base, src_rel))
        try:
            dfd = _open_dir_chain(base_fd, _parts(dir_rel), _label(base, dir_rel))
        except Refused as e:
            raise Refused(f"{_label(base, dir_rel)}: {e}") from e
        try:
            tmp = f".{name}.{os.urandom(6).hex()}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                try:
                    os.write(fd, data)
                    os.fsync(fd)
                    _apply(fd, owner, mode)
                finally:
                    os.close(fd)
                os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
                raise
        finally:
            os.close(dfd)
    finally:
        os.close(base_fd)


def cmd_remove(base: str, dir_rel: str, name: str) -> None:
    """Remove DIR_REL/NAME when it is there: a regular file, or a link itself (never followed). A
    missing folder or file is not an error; a folder at NAME is refused."""
    if "/" in name or name in ("", ".", ".."):
        raise Refused(f"bad file name {name!r}")
    base_fd = _open_base(base)
    try:
        try:
            dfd = _open_dir_chain(base_fd, _parts(dir_rel), _label(base, dir_rel))
        except FileNotFoundError:
            return
        except Refused as e:
            raise Refused(f"{_label(base, dir_rel)}: {e}") from e
        try:
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                return
            if stat.S_ISDIR(st.st_mode):
                raise Refused(f"{_label(base, dir_rel)}/{name}: is a folder")
            os.unlink(name, dir_fd=dfd)
        finally:
            os.close(dfd)
    finally:
        os.close(base_fd)


def main(argv: list[str]) -> int:
    try:
        if len(argv) >= 5 and argv[0] == "set":
            cmd_set(argv[1], argv[2], argv[3], argv[4:])
        elif len(argv) == 5 and argv[0] == "dir":
            cmd_dir(*argv[1:])
        elif len(argv) == 7 and argv[0] == "copy":
            cmd_copy(*argv[1:])
        elif len(argv) == 7 and argv[0] == "copy-certs":
            cmd_copy(*argv[1:], certs_only=True)
        elif len(argv) == 4 and argv[0] == "remove":
            cmd_remove(*argv[1:])
        elif len(argv) == 3 and argv[0] == "read":
            cmd_read(*argv[1:])
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except Refused as e:
        print(f"ERROR: {e}: refused (root never acts through a link or on a special file)", file=sys.stderr)
        return 3
    except NotCertificates as e:
        print(f"ERROR: {e}: refused (only certificates are copied to the sidecar's certs/public)", file=sys.stderr)
        return 4
    except OSError as e:
        print(f"ERROR: {e.strerror or e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
