"""Streaming checks for an uploaded offline update file (W4-U round 3).

The update bundle is a directory; the Admin UI uploads it as one POSIX tar
(ustar or pax), built by ``scripts/release/build-update-bundle.sh --tar``. The
sidecar checks every tar header while the bytes stream through to the host
agent, which unpacks the file into a root-only slot under
``/var/lib/amastan/update/upload/`` and repeats the same checks
(``appliance-cli/internal/agent/update.go``). The host is the authority: this
module only stops a bad file early. The signature is verified on the host
(``amastan update verify`` / ``amastan-priv update-apply``), never here.

Accepted: regular files and directories, clean relative names made of
``[A-Za-z0-9._-]`` components, at most 8 levels deep, no duplicates, at most
``UPDATE_UPLOAD_MAX_MEMBERS`` entries and ``UPDATE_UPLOAD_MAX_BYTES`` bytes, and
``manifest.json`` plus ``manifest.json.sig`` at the top. Refused: absolute
paths, ``..``, links, devices, FIFOs, GNU/v7 headers, PAX keys other than
path/size/times, and non-zero bytes after the end of the archive.
"""

from __future__ import annotations

import re

# Same values as the host agent (appliance-cli/internal/agent/update.go).
UPDATE_UPLOAD_MAX_BYTES = 8 * 1024 * 1024 * 1024
UPDATE_UPLOAD_MAX_MEMBERS = 1024
_MAX_DEPTH = 8
_MAX_NAME = 255
_MAX_PAX_BYTES = 64 * 1024
_BLOCK = 512

_COMPONENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_ALLOWED_PAX_KEYS = frozenset({"path", "size", "mtime", "atime", "ctime"})
_REQUIRED = ("manifest.json", "manifest.json.sig")


class TarRefused(ValueError):
    """The update file breaks a tar safety rule."""


def clean_member_name(raw: str, *, is_dir: bool) -> str | None:
    """Return the cleaned relative member name, or ``None`` for the archive's own top dir."""
    if "\x00" in raw or "\\" in raw:
        raise TarRefused(f"member name {raw!r} has illegal characters")
    if raw.startswith("/"):
        raise TarRefused(f"member {raw!r} has an absolute path")
    name = raw[2:] if raw.startswith("./") else raw
    if is_dir and name.endswith("/"):
        name = name[:-1]
    if name in ("", "."):
        if is_dir:
            return None
        raise TarRefused(f"member {raw!r} has no name")
    if len(name) > _MAX_NAME:
        raise TarRefused("member name too long")
    parts = name.split("/")
    if len(parts) > _MAX_DEPTH:
        raise TarRefused(f"member {raw!r} is nested too deep")
    for part in parts:
        if part == "..":
            raise TarRefused(f"member {raw!r} climbs out with ..")
        if part in ("", ".") or not _COMPONENT_RE.match(part):
            raise TarRefused(f"member name {raw!r} is not allowed")
    return name


def _cstr(field: bytes) -> str:
    end = field.find(b"\x00")
    if end >= 0:
        field = field[:end]
    try:
        return field.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TarRefused("member name is not UTF-8") from exc


def _octal(field: bytes) -> int:
    if field and field[0] & 0x80:
        raise TarRefused("base-256 sizes are not accepted")
    text = field.replace(b"\x00", b" ").strip()
    if not text:
        return 0
    if not re.fullmatch(rb"[0-7]+", text):
        raise TarRefused("bad octal field in a tar header")
    return int(text, 8)


def _padded(size: int) -> int:
    return (size + _BLOCK - 1) // _BLOCK * _BLOCK


def _parse_pax(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    pos = 0
    while pos < len(data):
        space = data.find(b" ", pos)
        if space < 0:
            raise TarRefused("malformed extended header")
        try:
            length = int(data[pos:space])
        except ValueError as exc:
            raise TarRefused("malformed extended header") from exc
        if length <= 0 or pos + length > len(data):
            raise TarRefused("malformed extended header")
        record = data[space + 1 : pos + length]
        if not record.endswith(b"\n") or b"=" not in record:
            raise TarRefused("malformed extended header")
        key, _, value = record[:-1].partition(b"=")
        k = key.decode("utf-8", errors="strict")
        if k not in _ALLOWED_PAX_KEYS:
            raise TarRefused(f"extended header key {k!r} is not accepted")
        out[k] = value.decode("utf-8", errors="strict")
        pos += length
    return out


class TarStreamChecker:
    """Incremental tar header checker: ``feed()`` chunks, then ``finish()``."""

    def __init__(
        self,
        *,
        max_bytes: int = UPDATE_UPLOAD_MAX_BYTES,
        max_members: int = UPDATE_UPLOAD_MAX_MEMBERS,
    ) -> None:
        self.max_bytes = max_bytes
        self.max_members = max_members
        self.members = 0
        self.file_bytes = 0
        self._buf = bytearray()
        self._state = "header"  # header | skip | pax | end
        self._skip = 0
        self._pax_size = 0
        self._pax: dict[str, str] | None = None
        self._seen: dict[str, str] = {}
        self._zero_blocks = 0

    def feed(self, chunk: bytes) -> None:
        self._buf.extend(chunk)
        while True:
            if self._state == "end":
                if any(self._buf):
                    raise TarRefused("data after the end of the tar archive")
                self._buf.clear()
                return
            if self._state == "skip":
                take = min(self._skip, len(self._buf))
                del self._buf[:take]
                self._skip -= take
                if self._skip:
                    return
                self._state = "header"
                continue
            if self._state == "pax":
                need = _padded(self._pax_size)
                if len(self._buf) < need:
                    return
                if self._pax is not None:
                    raise TarRefused("two extended headers in a row")
                self._pax = _parse_pax(bytes(self._buf[: self._pax_size]))
                del self._buf[:need]
                self._state = "header"
                continue
            if len(self._buf) < _BLOCK:
                return
            block = bytes(self._buf[:_BLOCK])
            del self._buf[:_BLOCK]
            if not any(block):
                self._zero_blocks += 1
                if self._pax is not None:
                    raise TarRefused("extended header without a member")
                self._state = "end"
                continue
            self._header(block)

    def _header(self, block: bytes) -> None:
        stored = _octal(block[148:156])
        calc = sum(block[:148]) + 8 * 0x20 + sum(block[156:])
        if stored != calc:
            raise TarRefused("not a valid tar file (header checksum)")
        if block[257:263] != b"ustar\x00" or block[263:265] != b"00":
            raise TarRefused("not POSIX ustar/pax (GNU or v7 tar is not accepted)")
        typeflag = block[156:157]
        size = _octal(block[124:136])
        if typeflag == b"x":
            if size > _MAX_PAX_BYTES:
                raise TarRefused("extended header too large")
            self._pax_size = size
            self._state = "pax"
            return
        if typeflag not in (b"0", b"\x00", b"5"):
            raise TarRefused("only regular files and directories are allowed (links and devices are refused)")
        name = _cstr(block[0:100])
        prefix = _cstr(block[345:500])
        if prefix:
            name = f"{prefix}/{name}"
        pax, self._pax = self._pax, None
        if pax:
            if "path" in pax:
                name = pax["path"]
            if "size" in pax:
                try:
                    size = int(pax["size"])
                except ValueError as exc:
                    raise TarRefused("bad size in extended header") from exc
        self.members += 1
        if self.members > self.max_members:
            raise TarRefused(f"more than {self.max_members} members")
        is_dir = typeflag == b"5"
        clean = clean_member_name(name, is_dir=is_dir)
        if clean is None:
            return
        if clean in self._seen:
            raise TarRefused(f"member {clean!r} appears twice")
        if is_dir:
            if size:
                raise TarRefused("a directory entry carries data")
            self._seen[clean] = "dir"
            return
        if size < 0 or size > self.max_bytes - self.file_bytes:
            raise TarRefused(f"update file is larger than {self.max_bytes} bytes")
        self._seen[clean] = "file"
        self.file_bytes += size
        self._skip = _padded(size)
        self._state = "skip" if self._skip else "header"

    def finish(self) -> None:
        if self._state != "end" or self._buf:
            raise TarRefused("upload cut off before the end of the tar archive")
        for req in _REQUIRED:
            if self._seen.get(req) != "file":
                raise TarRefused(f"{req} is missing at the top of the update file")
