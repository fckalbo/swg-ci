"""Compile suffix policy rules into ``swg-suffix-v1`` binary snapshots."""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import Iterable

from .. import tld as tldextract  # offline public-suffix list (D6)

from .bloom import BloomFilter

logger = logging.getLogger(__name__)

SUFFIX_MAGIC = b"SWGSUF1\0"
SUFFIX_FORMAT_VERSION = 1
SUFFIX_HEADER_SIZE = 32
SUFFIX_INDEX_ENTRY_SIZE = 8

EXACT_MAGIC = b"SWGEXCT1"
EXACT_FORMAT_VERSION = 1
EXACT_HEADER_SIZE = 32
EXACT_INDEX_ENTRY_SIZE = 8

VERDICT_ALLOW = 0
VERDICT_BLOCK = 1

CDN_CLASS_DEDICATED = 0
CDN_CLASS_TENANT = 1
CDN_CLASS_SHARED = 2


@dataclass(frozen=True, slots=True)
class SuffixRule:
    """One registrable-domain suffix rule."""

    suffix: str
    verdict: int
    cdn_class: int
    flags: int = 0


@dataclass(frozen=True, slots=True)
class L1WasmPayload:
    """Compiled L1 artifacts embedded in Envoy Wasm ``policy_bundle`` JSON."""

    suffix_bytes: bytes
    allow_exact_bytes: bytes
    block_exact_bytes: bytes
    allow_bloom_bytes: bytes
    block_bloom_bytes: bytes
    suffix_meta: dict[str, int]
    allow_exact_meta: dict[str, int]
    block_exact_meta: dict[str, int]
    bloom_bits: int
    bloom_hashes: int
    # W2-PF23: hosts with an operator override; filter checks this before any list/suffix.
    override_exact_bytes: bytes = b""
    override_exact_meta: dict[str, int] | None = None


def normalize_suffix(suffix: str) -> str:
    return (suffix or "").strip().lower().strip(".")


def normalize_exact_domain(domain: str) -> str:
    """Lowercase ASCII hostname suitable for L1 exact-set membership."""
    d = (domain or "").strip().lower().strip(".")
    if not d or not d.isascii() or "." not in d:
        return ""
    labels = d.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return ""
    if not all(label.replace("-", "").isalnum() for label in labels):
        return ""
    return d


def is_valid_suffix_rule(suffix: str) -> bool:
    """PSL guard: rule must be a registrable domain (eTLD+1), not a public suffix alone."""
    suffix = normalize_suffix(suffix)
    if not suffix or "." not in suffix:
        return False
    labels = suffix.split(".")
    if len(labels) < 2:
        return False
    if any(not label or len(label) > 63 for label in labels):
        return False
    if not all(label.isascii() and label.replace("-", "").isalnum() for label in labels):
        return False
    ext = tldextract.extract(f"probe.{suffix}")
    if ext.registered_domain != suffix:
        return False
    return True


def merge_suffix_rules(rules: Iterable[SuffixRule]) -> list[SuffixRule]:
    """Deduplicate by suffix; block beats allow; longest suffix kept on tie."""
    by_suffix: dict[str, SuffixRule] = {}
    for rule in rules:
        suffix = normalize_suffix(rule.suffix)
        if not suffix:
            continue
        existing = by_suffix.get(suffix)
        if existing is None:
            by_suffix[suffix] = SuffixRule(suffix, rule.verdict, rule.cdn_class, rule.flags)
            continue
        if rule.verdict == VERDICT_BLOCK and existing.verdict != VERDICT_BLOCK:
            by_suffix[suffix] = SuffixRule(suffix, rule.verdict, rule.cdn_class, rule.flags)
        elif rule.verdict == existing.verdict and rule.cdn_class != existing.cdn_class:
            by_suffix[suffix] = SuffixRule(suffix, rule.verdict, rule.cdn_class, rule.flags)
    return sorted(by_suffix.values(), key=lambda r: r.suffix)


def compile_suffix_rules(rules: Iterable[SuffixRule]) -> tuple[bytes, dict[str, int]]:
    """Build ``suffix.bin`` bytes and compile metadata counters."""
    valid: list[SuffixRule] = []
    dropped_psl = 0
    for rule in rules:
        suffix = normalize_suffix(rule.suffix)
        if not is_valid_suffix_rule(suffix):
            dropped_psl += 1
            logger.warning("Suffix compiler dropped invalid/PSL rule: %r", suffix or rule.suffix)
            continue
        valid.append(SuffixRule(suffix, rule.verdict, rule.cdn_class, rule.flags))

    merged = merge_suffix_rules(valid)
    payload = bytearray()
    index_entries: list[tuple[int, int, int, int, int]] = []
    for rule in merged:
        raw = rule.suffix.encode("ascii")
        offset = len(payload)
        payload.extend(raw)
        index_entries.append(
            (offset, len(raw), rule.verdict, rule.cdn_class, rule.flags),
        )

    header = struct.pack(
        "<8sHII14s",
        SUFFIX_MAGIC,
        SUFFIX_FORMAT_VERSION,
        len(index_entries),
        0,
        b"\x00" * 14,
    )
    assert len(header) == SUFFIX_HEADER_SIZE

    index_blob = bytearray()
    for offset, length, verdict, cdn_class, flags in index_entries:
        index_blob.extend(struct.pack("<IBBBB", offset, length, verdict, cdn_class, flags))

    body = bytes(header) + bytes(index_blob) + bytes(payload)
    meta = {
        "count": len(merged),
        "allow_dedicated": sum(
            1 for r in merged if r.verdict == VERDICT_ALLOW and r.cdn_class == CDN_CLASS_DEDICATED
        ),
        "allow_tenant": sum(1 for r in merged if r.verdict == VERDICT_ALLOW and r.cdn_class == CDN_CLASS_TENANT),
        "allow_shared": sum(1 for r in merged if r.verdict == VERDICT_ALLOW and r.cdn_class == CDN_CLASS_SHARED),
        "block": sum(1 for r in merged if r.verdict == VERDICT_BLOCK),
        "dropped_psl": dropped_psl,
    }
    return body, meta


def compile_exact_domains(domains: Iterable[str]) -> tuple[bytes, dict[str, int]]:
    """Build ``swg-exact-v1`` bytes: sorted lowercase ASCII hostnames + binary-search index."""
    merged = sorted({normalize_exact_domain(d) for d in domains if normalize_exact_domain(d)})
    payload = bytearray()
    index_blob = bytearray()
    kept = 0
    for domain in merged:
        raw = domain.encode("ascii")
        if len(raw) > 255:
            logger.warning("Exact compiler dropped overlong domain: %r", domain)
            continue
        offset = len(payload)
        payload.extend(raw)
        index_blob.extend(struct.pack("<IBBBB", offset, len(raw), 0, 0, 0))
        kept += 1

    header = struct.pack(
        "<8sHII14s",
        EXACT_MAGIC,
        EXACT_FORMAT_VERSION,
        kept,
        0,
        b"\x00" * 14,
    )
    assert len(header) == EXACT_HEADER_SIZE
    body = bytes(header) + bytes(index_blob) + bytes(payload)
    return body, {"count": kept}


def compile_bloom_bitmask(
    domains: Iterable[str],
    *,
    size_bits: int,
    num_hashes: int,
) -> bytes:
    """Compile Tranco-scale domain sets into a raw bitmask Bloom filter byte array."""
    bloom = BloomFilter(size_bits=max(8, int(size_bits)), num_hashes=max(1, int(num_hashes)))
    bloom.add_many(d for d in domains if d and str(d).strip())
    return bloom.to_bytes()


def compile_l1_wasm_payload(
    *,
    suffix_rules: Iterable[SuffixRule],
    allow_exact_domains: Iterable[str],
    block_exact_domains: Iterable[str],
    allow_bloom_domains: Iterable[str],
    block_bloom_domains: Iterable[str],
    bloom_bits: int = 2_000_000,
    bloom_hashes: int = 7,
    override_exact_domains: Iterable[str] | None = None,
) -> L1WasmPayload:
    """Assemble suffix matrix, exact sets, and Bloom bitmasks for inline Wasm embedding."""
    suffix_bytes, suffix_meta = compile_suffix_rules(suffix_rules)
    allow_exact_bytes, allow_exact_meta = compile_exact_domains(allow_exact_domains)
    block_exact_bytes, block_exact_meta = compile_exact_domains(block_exact_domains)
    override_exact_bytes, override_exact_meta = compile_exact_domains(override_exact_domains or ())
    allow_bloom_bytes = compile_bloom_bitmask(
        allow_bloom_domains, size_bits=bloom_bits, num_hashes=bloom_hashes
    )
    block_bloom_bytes = compile_bloom_bitmask(
        block_bloom_domains, size_bits=bloom_bits, num_hashes=bloom_hashes
    )
    return L1WasmPayload(
        suffix_bytes=suffix_bytes,
        allow_exact_bytes=allow_exact_bytes,
        block_exact_bytes=block_exact_bytes,
        allow_bloom_bytes=allow_bloom_bytes,
        block_bloom_bytes=block_bloom_bytes,
        suffix_meta=suffix_meta,
        allow_exact_meta=allow_exact_meta,
        block_exact_meta=block_exact_meta,
        bloom_bits=int(bloom_bits),
        bloom_hashes=int(bloom_hashes),
        override_exact_bytes=override_exact_bytes,
        override_exact_meta=override_exact_meta,
    )
