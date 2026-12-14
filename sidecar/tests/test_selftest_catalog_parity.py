"""ST catalog parity: sidecar CHECKS ids/titles must match appliance-cli golden JSON."""

from __future__ import annotations

import json
from pathlib import Path

from sidecar.app.selftest import probe

CATALOG_JSON = (
    Path(__file__).resolve().parents[2]
    / "appliance-cli"
    / "internal"
    / "selftest"
    / "sidecar_probe_catalog.json"
)


def test_sidecar_checks_match_golden_catalog() -> None:
    golden = json.loads(CATALOG_JSON.read_text(encoding="utf-8"))
    golden_pairs = [(row["id"], row["title"]) for row in golden]
    assert probe.declared_probe_catalog() == golden_pairs
