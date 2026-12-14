#!/usr/bin/env python3
"""Unit tests for lib-export-image-bundle aggregate (no docker)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
LIB = REPO / "scripts/release/lib-export-image-bundle.py"


def test_aggregate_dedupes_services() -> None:
    pairs = "\n".join(
        [
            "sidecar-a\tamastan/sidecar:abc123",
            "dlp-worker\tamastan/sidecar:abc123",
            "mongo-rs-0\tmongo:8@sha256:deadbeef",
            "mongo-rs-init\tmongo:8@sha256:deadbeef",
        ]
    )
    proc = subprocess.run(
        [sys.executable, str(LIB), "aggregate"],
        input=pairs,
        text=True,
        capture_output=True,
        env={"COMPOSE_SERVICES": "sidecar-a,dlp-worker,mongo-rs-0,mongo-rs-init"},
        check=True,
    )
    data = __import__("json").loads(proc.stdout)
    assert len(data) == 2
    sidecar = next(r for r in data if r["image"].startswith("amastan/"))
    assert sidecar["services"] == ["dlp-worker", "sidecar-a"]
    assert sidecar["bundle"] == "amastan_sidecar_abc123.tar.zst"
    mongo = next(r for r in data if r["image"].startswith("mongo"))
    assert "mongo-rs-0" in mongo["services"]
    assert "_deadbeef" in mongo["bundle"]


if __name__ == "__main__":
    test_aggregate_dedupes_services()
    print("test_export_image_bundle_aggregate: OK")