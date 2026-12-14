"""Install the product SDS + certs layout into a harness /etc/envoy tree.

Compose mounts:
  ./certs/envoy           -> /etc/envoy/certs:ro
  ./config/envoy-sds-leaf.yaml -> /etc/envoy/sds/leaf.yaml:ro

Live harnesses that bind a single host tree at /etc/envoy must place the same
paths under that tree so rendered listeners.yaml.j2 (SDS) can warm.
"""

from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def install_product_sds_layout(envoy_root: Path, *, ensure_ca: bool = True) -> None:
    """Copy static SDS config and ensure ca.crt exists beside the leaf pair."""
    sds = envoy_root / "sds"
    sds.mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / "config" / "envoy-sds-leaf.yaml", sds / "leaf.yaml")
    certs = envoy_root / "certs"
    certs.mkdir(parents=True, exist_ok=True)
    if ensure_ca and (certs / "server.crt").is_file() and not (certs / "ca.crt").is_file():
        shutil.copy(certs / "server.crt", certs / "ca.crt")
