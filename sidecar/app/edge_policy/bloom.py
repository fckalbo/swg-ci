"""Minimal Bloom filter export for Wasm policy lookup (SHA256-derived hashes)."""

from __future__ import annotations

import hashlib
import struct
from typing import Iterable


def _bit_indexes(value: str, *, size_bits: int, num_hashes: int) -> list[int]:
    """SHA-256 double-hash indexes; wrapping u64 math matches the Wasm filter.

    Python unlimited ints diverge from ``my-wasm-filter`` ``wrapping_add`` /
    ``wrapping_mul`` whenever ``h1 + i*h2`` exceeds 2^64-1. At production
    ``EDGE_POLICY_BLOOM_BITS`` (15e6) that is the common case, so a host the
    builder inserted was invisible to Rust ``might_contain`` (W2-PF23 / N11).
    Power-of-two bit sizes mask the bug (``2^64 % bits == 0``).
    """
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    h1 = struct.unpack("<Q", digest[:8])[0]
    h2 = struct.unpack("<Q", digest[8:16])[0]
    if size_bits <= 0:
        return []
    out: list[int] = []
    for i in range(num_hashes):
        mul = (i * h2) & 0xFFFFFFFFFFFFFFFF
        combined = (h1 + mul) & 0xFFFFFFFFFFFFFFFF
        out.append(combined % size_bits)
    return out


class BloomFilter:
    """Simple bit-array Bloom filter with deterministic hashing."""

    def __init__(self, *, size_bits: int = 2_000_000, num_hashes: int = 7) -> None:
        self.size_bits = max(8, int(size_bits))
        self.num_hashes = max(1, int(num_hashes))
        self._bytes = bytearray((self.size_bits + 7) // 8)

    def add(self, value: str) -> None:
        for idx in _bit_indexes(value, size_bits=self.size_bits, num_hashes=self.num_hashes):
            byte_i, bit_i = divmod(idx, 8)
            self._bytes[byte_i] |= 1 << bit_i

    def add_many(self, values: Iterable[str]) -> None:
        for value in values:
            if value:
                self.add(value)

    def might_contain(self, value: str) -> bool:
        for idx in _bit_indexes(value, size_bits=self.size_bits, num_hashes=self.num_hashes):
            byte_i, bit_i = divmod(idx, 8)
            if not (self._bytes[byte_i] & (1 << bit_i)):
                return False
        return True

    def to_bytes(self) -> bytes:
        return bytes(self._bytes)
