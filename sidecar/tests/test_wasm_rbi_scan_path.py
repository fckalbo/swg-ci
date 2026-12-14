"""Wasm RBI preparing path: F-342 local HTML; F-343 no Goblin / AI-SWG branding.

The committed ``config/my_wasm_filter.wasm`` is rebuilt by the CTO with the pinned
toolchain. Until that rebuild, the binary may still contain pre-F-342
``scan_path=rbi_isolation`` / branding strings — source must not reintroduce them,
and the binary must never regain ``goblin_isolation``.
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
