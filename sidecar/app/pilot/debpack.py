"""Read a Debian binary package and add the appliance pin to it, reproducibly (W7-LINUX L7).

A ``.deb`` is an ``ar`` archive: ``debian-binary``, ``control.tar.*`` and ``data.tar.*``. The
per-appliance package is the generic one with ``/usr/share/amastan-agent/bundle/{ca.crt,
box-public-key.pem, appliance-address.json}`` added to ``data.tar.xz`` (root 0644, folders 0755);
the control part (package name, version, maintainer scripts) is the generic package's, byte for
byte. The same inputs always give the same bytes (member order, owners and times come from the
generic package), so every sidecar of an HA pair serves the file whose sha256 the signed row names.
"""

from __future__ import annotations

import gzip
import io
import lzma
import tarfile

AR_MAGIC = b"!<arch>\n"
BUNDLE_PREFIX = "./usr/share/amastan-agent/bundle"
_BUNDLE_DIRS = ("./usr/", "./usr/share/", "./usr/share/amastan-agent/", BUNDLE_PREFIX + "/")
_HEADER = 60


def _members(deb: bytes) -> list[tuple[bytes, str, bytes]]:
    """(raw 60-byte header, name, data) of each ar member."""
    if not deb.startswith(AR_MAGIC):
        raise ValueError("not a Debian package (no ar header)")
    out: list[tuple[bytes, str, bytes]] = []
    i = len(AR_MAGIC)
    while i < len(deb):
        head = deb[i : i + _HEADER]
        if len(head) < _HEADER or head[58:60] != b"`\n":
            raise ValueError("not a Debian package (bad ar member header)")
        name = head[:16].decode("ascii", "replace").strip().rstrip("/")
        try:
            size = int(head[48:58].decode("ascii").strip())
        except ValueError as exc:
            raise ValueError("not a Debian package (bad ar member size)") from exc
        data = deb[i + _HEADER : i + _HEADER + size]
        if len(data) != size:
            raise ValueError("not a Debian package (truncated)")
        out.append((head, name, data))
        i += _HEADER + size + (size % 2)
    names = [m[1] for m in out]
    if not names or names[0] != "debian-binary" or not any(n.startswith("control.tar") for n in names):
        raise ValueError("not a Debian package (members %s)" % names)
    return out


def _decompress(name: str, data: bytes) -> bytes:
    if name.endswith(".xz"):
        return lzma.decompress(data)
    if name.endswith(".gz"):
        return gzip.decompress(data)
    if name.endswith(".tar"):
        return data
    raise ValueError(f"unsupported compression for {name} (build the package with dpkg-deb -Zxz)")


def read_control(deb: bytes) -> dict[str, str]:
    """The ``control`` fields (Package, Version, Architecture, ...)."""
    for _head, name, data in _members(deb):
        if not name.startswith("control.tar"):
            continue
        with tarfile.open(fileobj=io.BytesIO(_decompress(name, data))) as tf:
            for m in tf.getmembers():
                if m.name in ("./control", "control") and m.isfile():
                    f = tf.extractfile(m)
                    text = f.read().decode("utf-8", "replace") if f else ""
                    fields: dict[str, str] = {}
                    for line in text.splitlines():
                        if line[:1] in (" ", "\t") or ":" not in line:
                            continue
                        key, _, value = line.partition(":")
                        fields[key.strip()] = value.strip()
                    return fields
    raise ValueError("the package has no control file")


def add_bundle(deb: bytes, files: dict[str, bytes]) -> bytes:
    """The package with ``files`` added under ``/usr/share/amastan-agent/bundle`` (root 0644).

    Refused when the package already carries a bundle (a per-appliance package is never re-pinned)
    or its data part is not ``data.tar.xz``.
    """
    members = _members(deb)
    idx = next((i for i, m in enumerate(members) if m[1].startswith("data.tar")), None)
    if idx is None:
        raise ValueError("the package has no data part")
    head, name, data = members[idx]
    if name != "data.tar.xz":
        raise ValueError(f"the package's data part is {name}, not data.tar.xz (build it with dpkg-deb -Zxz)")
    src = tarfile.open(fileobj=io.BytesIO(lzma.decompress(data)))
    out = io.BytesIO()
    with src, tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as dst:
        present: set[str] = set()
        mtime = 0
        for m in src.getmembers():
            if m.name.rstrip("/").startswith(BUNDLE_PREFIX):
                raise ValueError("the package already carries an appliance pin (use the generic package)")
            present.add(m.name if not m.isdir() else m.name.rstrip("/") + "/")
            mtime = max(mtime, int(m.mtime))
            dst.addfile(m, src.extractfile(m) if m.isfile() else None)

        def info(path: str, mode: int) -> tarfile.TarInfo:
            ti = tarfile.TarInfo(path)
            ti.mode, ti.uid, ti.gid, ti.uname, ti.gname, ti.mtime = mode, 0, 0, "root", "root", mtime
            return ti

        for d in _BUNDLE_DIRS:
            if d not in present:
                ti = info(d, 0o755)
                ti.type = tarfile.DIRTYPE
                dst.addfile(ti)
        for fname in sorted(files):
            if "/" in fname or fname in ("", ".", ".."):
                raise ValueError(f"bad bundle file name {fname!r}")
            body = files[fname]
            ti = info(f"{BUNDLE_PREFIX}/{fname}", 0o644)
            ti.size = len(body)
            dst.addfile(ti, io.BytesIO(body))
    new_data = lzma.compress(out.getvalue(), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=6)
    new_head = head[:48] + f"{len(new_data):<10}".encode("ascii") + head[58:]
    members[idx] = (new_head, name, new_data)
    buf = io.BytesIO()
    buf.write(AR_MAGIC)
    for h, _n, d in members:
        buf.write(h)
        buf.write(d)
        if len(d) % 2:
            buf.write(b"\n")
    return buf.getvalue()
