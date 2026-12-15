"""Parity: shared backup fixtures must get the verify verdict from the API path.

Go dir-mode verify was removed from release builds (W4-B round 7); the CLI only calls this API.
Proof that dir-mode is unshipped: appliance-cli/internal/backup/parity_test.go and
``TestShippedBackupVerifyCannotTakeDirPath``. Fixtures live in
``sidecar/tests/fixtures/backup_verify_parity/``.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
from fastapi import HTTPException

from sidecar.app import backup_api as backup_mod

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "backup_verify_parity"


def _load_manifest() -> dict:
    return json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))


def _load_caps() -> dict:
    return json.loads((FIXTURES / "caps.json").read_text(encoding="utf-8"))


def _gzip_json_bytes(raw: bytes) -> bytes:
    return gzip.compress(raw, compresslevel=9)


def _api_verdict(compressed: bytes, *, caps_override: dict | None) -> str:
    """Return ``ok`` or ``refuse`` using the same capped load + payload verify as the API."""
    old = {
        "compressed": backup_mod.BACKUP_UPLOAD_MAX_COMPRESSED_BYTES,
        "decompressed": backup_mod.BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES,
        "entries": backup_mod.BACKUP_UPLOAD_MAX_ENTRIES,
    }
    try:
        if caps_override:
            if "max_compressed_bytes" in caps_override:
                backup_mod.BACKUP_UPLOAD_MAX_COMPRESSED_BYTES = int(caps_override["max_compressed_bytes"])
            if "max_decompressed_bytes" in caps_override:
                backup_mod.BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES = int(
                    caps_override["max_decompressed_bytes"]
                )
            if "max_entries" in caps_override:
                backup_mod.BACKUP_UPLOAD_MAX_ENTRIES = int(caps_override["max_entries"])
        if len(compressed) > backup_mod.BACKUP_UPLOAD_MAX_COMPRESSED_BYTES:
            return "refuse"
        try:
            raw = backup_mod.decompress_gzip_limited(
                compressed, max_decompressed=backup_mod.BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES
            )
        except ValueError:
            return "refuse"
        try:
            data = backup_mod._parse_backup_json(raw)
        except HTTPException:
            return "refuse"
        if backup_mod.count_backup_entries(data) > backup_mod.BACKUP_UPLOAD_MAX_ENTRIES:
            return "refuse"
        try:
            backup_mod.verify_backup_payload(data)
        except HTTPException:
            return "refuse"
        return "ok"
    finally:
        backup_mod.BACKUP_UPLOAD_MAX_COMPRESSED_BYTES = old["compressed"]
        backup_mod.BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES = old["decompressed"]
        backup_mod.BACKUP_UPLOAD_MAX_ENTRIES = old["entries"]


def _case_compressed(case: dict) -> bytes:
    path = FIXTURES / case["file"]
    fmt = case.get("format") or "json"
    if fmt == "json":
        return _gzip_json_bytes(path.read_bytes())
    if fmt == "raw_gzip_payload":
        # Wrap arbitrary bytes as a gzip member (valid gzip, invalid backup JSON).
        return _gzip_json_bytes(path.read_bytes())
    if fmt == "compressed_bytes":
        # File bytes are the compressed backup as the API/CLI would read them on disk.
        return path.read_bytes()
    raise AssertionError(f"unknown fixture format: {fmt}")


def test_shared_caps_match_api_defaults():
    caps = _load_caps()
    assert backup_mod.BACKUP_UPLOAD_MAX_COMPRESSED_BYTES == caps["max_compressed_bytes"]
    assert backup_mod.BACKUP_UPLOAD_MAX_DECOMPRESSED_BYTES == caps["max_decompressed_bytes"]
    assert backup_mod.BACKUP_UPLOAD_MAX_ENTRIES == caps["max_entries"]


@pytest.mark.parametrize("case", _load_manifest()["cases"], ids=lambda c: c["id"])
def test_api_verify_parity_fixtures(case: dict):
    compressed = _case_compressed(case)
    got = _api_verdict(compressed, caps_override=case.get("caps_override"))
    assert got == case["expect"], f"{case['id']}: API got {got!r}, want {case['expect']!r}"
