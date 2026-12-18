#!/usr/bin/env python3
"""Trim a streamOptimized VMDK to the end of its end-of-stream (EOS) marker.

qemu-img pads its streamOptimized output with zeros after the EOS marker. VMware's ovftool reads the
stream only up to that marker and checks the OVA manifest against the SHA-256 of what it read, so a
manifest computed over the padded file never matches and the import fails ("SHA digest of file
...-disk1.vmdk does not match manifest"; proof36, W4-HW-c: 64,512 zero bytes after the marker, and the
SHA-256 of the file up to the marker is exactly the digest ovftool computed).

Usage: vmdk-trim-to-eos.py [--check] FILE
  Walks the stream markers from the header's overHead to the EOS marker (an all-zero marker sector) or to
  the end of the file. Without --check it truncates the file just after the EOS marker and prints the bytes
  removed; with --check it only prints how many bytes follow the marker (0 when the file ends there).
Refuses (exit 1, file unchanged) when the header is not a streamOptimized sparse header, a marker is cut by
or runs past the end of the file, or any byte after the EOS marker is not zero.
"""

from __future__ import annotations

import os
import struct
import sys

SECTOR = 512
MAGIC = 0x564D444B  # "KDMV" little-endian
FLAG_COMPRESSED = 1 << 16
FLAG_MARKERS = 1 << 17
MARKER_EOS, MARKER_GT, MARKER_GD, MARKER_FOOTER = 0, 1, 2, 3


def fail(msg: str) -> None:
    print(f"vmdk-trim-to-eos: {msg}", file=sys.stderr)
    sys.exit(1)


def eos_end(f, size: int) -> int:
    """Byte offset where the stream ends: just after the EOS marker sector, or the end of the file when the
    last grain ends exactly there (qemu-img writes no EOS marker then; ovftool reads to the end of the file)."""
    hdr = f.read(SECTOR)
    if len(hdr) < 72:
        fail("file too short for a sparse VMDK header")
    magic, _version, flags = struct.unpack_from("<III", hdr, 0)
    if magic != MAGIC:
        fail("not a sparse VMDK (bad magic)")
    if not (flags & FLAG_MARKERS and flags & FLAG_COMPRESSED):
        fail("not a streamOptimized VMDK (no markers or no compression flag)")
    overhead = struct.unpack_from("<Q", hdr, 64)[0]  # sectors before the first marker
    pos = overhead * SECTOR
    while True:
        if pos == size:
            return size
        if pos + 16 > size:
            fail(f"a marker is cut by the end of the file at byte {pos}")
        f.seek(pos)
        val, msize, mtype = struct.unpack("<QII", f.read(16))
        if msize > 0:  # grain marker: LBA, compressed size, data; padded to a sector
            nxt = pos + 12 + msize
            nxt += (-nxt) % SECTOR
        elif mtype == MARKER_EOS:
            if val != 0:
                fail(f"malformed EOS marker at byte {pos}")
            if pos + SECTOR > size:
                fail(f"EOS marker at byte {pos} is cut by the end of the file")
            return pos + SECTOR
        elif mtype in (MARKER_GT, MARKER_GD, MARKER_FOOTER):  # marker sector, then val sectors of metadata
            nxt = pos + SECTOR + val * SECTOR
        else:
            fail(f"unknown marker type {mtype} at byte {pos}")
        if nxt > size:
            fail(f"marker at byte {pos} runs past the end of the file")
        pos = nxt


def main(argv: list[str]) -> None:
    check = argv[:1] == ["--check"]
    args = argv[1:] if check else argv
    if len(args) != 1:
        fail("usage: vmdk-trim-to-eos.py [--check] FILE")
    path = args[0]
    size = os.path.getsize(path)
    with open(path, "rb" if check else "r+b") as f:
        end = eos_end(f, size)
        f.seek(end)
        left = size - end
        while left:
            chunk = f.read(min(left, 1 << 20))
            if not chunk or chunk.count(0) != len(chunk):
                fail(f"non-zero bytes after the EOS marker (from byte {end}); not trimming")
            left -= len(chunk)
        if check:
            print(size - end)
            return
        if size > end:
            f.truncate(end)
            f.flush()
            os.fsync(f.fileno())
    print(f"vmdk-trim-to-eos: {path}: removed {size - end} zero bytes after the EOS marker (now {end} bytes)")


if __name__ == "__main__":
    main(sys.argv[1:])
