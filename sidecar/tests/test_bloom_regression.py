"""Regression: Wasm bloom L1 parity (unaffected by eval single-node profile)."""

from __future__ import annotations

from sidecar.app.edge_policy.bloom import BloomFilter


def test_bloom_exact_parity_roundtrip() -> None:
    """Bloom add/might_contain + bytes roundtrip unchanged."""
    bloom = BloomFilter(size_bits=8192, num_hashes=7)
    domains = ["allow1.example", "allow2.example", "block.evil"]
    bloom.add_many(domains)
    assert bloom.might_contain("allow1.example") is True
    assert bloom.might_contain("missing.example") is False
    raw = bloom.to_bytes()
    assert len(raw) == (8192 + 7) // 8
    copy = BloomFilter(size_bits=8192, num_hashes=7)
    copy._bytes = bytearray(raw)
    assert copy.might_contain("allow1.example") is True


def test_bloom_false_positive_rate_bounded() -> None:
    """Sanity: random non-member should usually miss small bloom."""
    bloom = BloomFilter(size_bits=4096, num_hashes=5)
    bloom.add("known.example")
    misses = sum(1 for i in range(50) if not bloom.might_contain(f"random-{i}.example"))
    assert misses >= 40
