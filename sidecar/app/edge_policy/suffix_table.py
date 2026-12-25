"""Load and query compiled ``suffix.bin`` edge-policy artifacts (L2 classify path)."""

from __future__ import annotations

import json
import logging
import struct
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .. import config
from .suffix_compiler import (
    CDN_CLASS_DEDICATED,
    CDN_CLASS_SHARED,
    CDN_CLASS_TENANT,
    SUFFIX_FORMAT_VERSION,
    SUFFIX_HEADER_SIZE,
    SUFFIX_INDEX_ENTRY_SIZE,
    SUFFIX_MAGIC,
    VERDICT_ALLOW,
    VERDICT_BLOCK,
)

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_loaded: SuffixTable | None = None
_loaded_version: int | None = None


@dataclass(frozen=True, slots=True)
class SuffixMatch:
    """Result of a suffix-table lookup on a hostname."""

    verdict: int
    cdn_class: int
    suffix_len: int
    # W11 s07a round 2: the suffix that matched (a tenant base's end time is read by it).
    suffix: str = ""


class SuffixTable:
    """Zero-copy suffix lookup over mmap-friendly ``suffix.bin`` bytes."""

    __slots__ = ("_data", "_count", "_version")

    def __init__(self, data: bytes, *, version: int | None = None) -> None:
        if len(data) < SUFFIX_HEADER_SIZE:
            raise ValueError("suffix.bin too small")
        magic, fmt_version, count, _reserved_u32, _padding = struct.unpack_from("<8sHII14s", data, 0)
        if magic != SUFFIX_MAGIC:
            raise ValueError(f"bad suffix magic: {magic!r}")
        if fmt_version != SUFFIX_FORMAT_VERSION:
            raise ValueError(f"unsupported suffix format version: {fmt_version}")
        index_end = SUFFIX_HEADER_SIZE + count * SUFFIX_INDEX_ENTRY_SIZE
        if index_end > len(data):
            raise ValueError("suffix index extends past file")
        self._data = data
        self._count = count
        self._version = version

    @property
    def count(self) -> int:
        return self._count

    @property
    def version(self) -> int | None:
        return self._version

    @classmethod
    def from_bytes(cls, data: bytes, *, version: int | None = None) -> SuffixTable:
        return cls(data, version=version)

    def _entry_suffix_bytes(self, index: int) -> memoryview:
        base = SUFFIX_HEADER_SIZE + index * SUFFIX_INDEX_ENTRY_SIZE
        offset, length, _verdict, _cdn_class, _flags = struct.unpack_from("<IBBBB", self._data, base)
        start = SUFFIX_HEADER_SIZE + self._count * SUFFIX_INDEX_ENTRY_SIZE + offset
        end = start + length
        return memoryview(self._data)[start:end]

    def _find_exact(self, candidate: bytes) -> int | None:
        """Binary search index sorted lexicographically by suffix string."""
        lo, hi = 0, self._count - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            mid_bytes = bytes(self._entry_suffix_bytes(mid))
            if mid_bytes == candidate:
                return mid
            if mid_bytes < candidate:
                lo = mid + 1
            else:
                hi = mid - 1
        return None

    def lookup(self, hostname: str) -> SuffixMatch | None:
        """Longest-match suffix walk on dot boundaries (right-to-left labels)."""
        host = (hostname or "").strip().lower()
        if not host or len(host) > 253:
            return None

        best: SuffixMatch | None = None
        best_len = -1

        for candidate in _dot_boundary_suffix_candidates(host):
            cand_b = candidate.encode("ascii")
            idx = self._find_exact(cand_b)
            if idx is None:
                continue
            base = SUFFIX_HEADER_SIZE + idx * SUFFIX_INDEX_ENTRY_SIZE
            _offset, length, verdict, cdn_class, _flags = struct.unpack_from("<IBBBB", self._data, base)
            if length > best_len:
                best_len = length
                best = SuffixMatch(verdict=verdict, cdn_class=cdn_class, suffix_len=length, suffix=candidate)
        return best


def _dot_boundary_suffix_candidates(host: str) -> Iterator[str]:
    """Yield suffix strings only at ``.`` label boundaries (never embedded substrings)."""
    for i, ch in enumerate(host):
        if ch == ".":
            suffix = host[i + 1 :]
            if suffix:
                yield suffix
    if host and "." not in host:
        yield host


def _policy_dir() -> Path:
    return Path(config.EDGE_POLICY_DIR)


def reload_from_disk() -> bool:
    """Load ``suffix.bin`` referenced by ``current.json``; thread-safe."""
    global _loaded, _loaded_version
    current_path = _policy_dir() / "current.json"
    if not current_path.is_file():
        with _lock:
            _loaded = None
            _loaded_version = None
        return False
    try:
        manifest = json.loads(current_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("suffix reload: could not read current.json: %s", exc)
        return False
    files = manifest.get("files") or {}
    suffix_name = files.get("suffix")
    if not suffix_name:
        with _lock:
            _loaded = None
            _loaded_version = manifest.get("version")
        return False
    suffix_path = _policy_dir() / suffix_name
    if not suffix_path.is_file():
        logger.warning("suffix reload: missing artifact %s", suffix_path)
        return False
    try:
        data = suffix_path.read_bytes()
        table = SuffixTable.from_bytes(data, version=int(manifest.get("version") or 0))
    except Exception as exc:
        logger.warning("suffix reload failed for %s: %s", suffix_path, exc)
        return False
    with _lock:
        _loaded = table
        _loaded_version = table.version
    logger.info(
        "Loaded suffix table v%s (%s rules) from %s",
        _loaded_version,
        table.count,
        suffix_path,
    )
    return True


def get_table() -> SuffixTable | None:
    with _lock:
        return _loaded


def lookup_allow_match(hostname: str) -> SuffixMatch | None:
    """The DEDICATED or TENANT allow rule hostname matches (longest suffix, with the base), else None.

    W11 s07a round 2: a TENANT match is an operator's wildcard base; the caller checks that base's own end time
    (``policy.repository.tenant_suffix_allow_state``) and, when it has ended, does not allow (never a shorter base).
    """
    table = get_table()
    if table is None:
        return None
    match = table.lookup(hostname)
    if match is None or match.verdict != VERDICT_ALLOW:
        return None
    return match if match.cdn_class in (CDN_CLASS_DEDICATED, CDN_CLASS_TENANT) else None


def lookup_allow(hostname: str) -> bool:
    """True when hostname matches an allow rule with DEDICATED or TENANT class."""
    return lookup_allow_match(hostname) is not None


def lookup_block(hostname: str) -> bool:
    """True when hostname matches an explicit block suffix rule."""
    table = get_table()
    if table is None:
        return False
    match = table.lookup(hostname)
    return match is not None and match.verdict == VERDICT_BLOCK


def lookup_shared(hostname: str) -> bool:
    """True when a SHARED-class suffix matched (informational; does not authorize)."""
    table = get_table()
    if table is None:
        return False
    match = table.lookup(hostname)
    return match is not None and match.cdn_class == CDN_CLASS_SHARED
