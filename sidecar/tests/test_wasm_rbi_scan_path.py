"""Wasm RBI preparing path: F-342 local HTML; F-343 no Goblin / AI-SWG branding.

The committed ``config/my_wasm_filter.wasm`` is rebuilt by the CTO with the pinned
toolchain. The shipped binary must carry the F-342 / F-343 source strings (positive tie
between source and binary) and none of the pre-F-342 ``scan_path=rbi_isolation`` or
old branding strings; it must never regain ``goblin_isolation``.
"""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LIB = REPO / "my-wasm-filter" / "src" / "lib.rs"
BLOCK = REPO / "my-wasm-filter" / "src" / "block_page.rs"
WASM = REPO / "config" / "my_wasm_filter.wasm"

FORBIDDEN = b"goblin_isolation"


def test_wasm_binary_contains_rbi_isolation_scan_path() -> None:
    assert LIB.is_file(), "my-wasm-filter source missing"
    assert BLOCK.is_file(), "block_page.rs missing"
    assert WASM.is_file(), "config/my_wasm_filter.wasm missing — run make build-wasm-filter"
    src = LIB.read_text(encoding="utf-8") + "\n" + BLOCK.read_text(encoding="utf-8")
    # F-342: Preparing HTML local reply, not a token-bearing Location scan_path.
    assert "rbi_response_prefers_local_html" in src
    assert "scan_path=rbi_isolation" not in src
    # F-343: Amastan / isolated only in product copy helpers.
    assert "Goblin RBI" not in src
    assert "Amastan AI-SWG" not in src
    assert "connect_rbi_fallback_html" in src
    blob = WASM.read_bytes()
    assert FORBIDDEN not in blob
    assert FORBIDDEN not in src.encode("utf-8")
    # The shipped binary is built from this source: each literal is in the source and in the blob.
    for needle in (
        "RBI preparing page local reply",  # F-342 local Preparing reply (lib.rs)
        "<h1>Isolated secure session required</h1>",  # F-343 CONNECT fallback (block_page.rs)
        "Direct CONNECT tunnels are not opened for unmanaged or policy-flagged destinations.",
    ):
        assert needle in src, needle
        assert needle.encode("utf-8") in blob, f"rebuild config/my_wasm_filter.wasm: {needle!r} missing"
    # Nor does the binary still carry the pre-F-342 redirect or the old branding.
    for stale in (b"scan_path=rbi_isolation", b"Goblin RBI", b"Amastan AI-SWG"):
        assert stale not in blob, stale
