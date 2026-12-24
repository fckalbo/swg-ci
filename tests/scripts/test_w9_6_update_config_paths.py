"""W9 UPDATE-COMPOSE for W9-6 (ruling W9-6 R3 Q5): an update ships the files the switch needs on the box.

W9-6 changes or adds four files the image ships and an update must carry (docs/design/w9-1-siem-tls.md §14.17):

* ``scripts/appliance/resolve_modules.py``: the module resolver. ``amastan-priv own-monitoring`` runs
  it from the install root (``appliance-cli/cmd/amastan-priv/own_monitoring_live.go``); an updated box
  with the old one answers "module resolver does not know the switch" and changes nothing.
* ``scripts/appliance/lib-modules.sh``: the deploy prune and the resolver exit status (Q3).
* ``compose/modules/own-monitoring-env.yml``: ``SWG_OWN_MONITORING`` reaches the sidecars (every layout
  but the Lite pack and lab ``lite``: Lite is frozen, ruling W9-6-LITE).
* ``scripts/release/lib-community-compose.sh``: the Community argv stops on a resolver refusal.

The apply script and the deploy scripts are lab (HA) files the image does not ship. W9-6 adds one
compose module (``own-monitoring-env.yml``) and no template or renderer. That the real bundle guard
passes on this tree is
``test_w9_5_update_config_paths.py::test_the_bundle_guard_passes_on_this_tree``.
"""

from __future__ import annotations

from pathlib import Path

from test_w9_update_compose_set import _config_paths  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
ALLOWLIST = ROOT / "packaging/image/amastan-source-paths.txt"
W9_6_SHIPPED = (
    "scripts/appliance/resolve_modules.py",
    "scripts/appliance/lib-modules.sh",
    "compose/modules/own-monitoring-env.yml",
    "scripts/release/lib-community-compose.sh",
)
W9_6_LAB_ONLY = (
    "scripts/appliance/apply-own-monitoring.sh",
    "scripts/appliance/deploy-appliance.sh",
    "scripts/appliance/deploy-lab-appliance-ha.sh",
    "scripts/ops/swg-admin.py",
)


def _shipped(rel: str) -> bool:
    entries = [line.strip() for line in ALLOWLIST.read_text(encoding="utf-8").splitlines()]
    entries = [e for e in entries if e and not e.startswith("#")]
    return any(rel == e or (e.endswith("/") and rel.startswith(e)) for e in entries)


def test_the_update_ships_the_w9_6_files() -> None:
    listed = set(_config_paths())
    for rel in W9_6_SHIPPED:
        assert (ROOT / rel).is_file(), f"{rel} is gone: the list here is stale"
        assert _shipped(rel), f"{rel} is not on the image allowlist: the classification here is stale"
        assert rel in listed, f"update bundle does not ship {rel} (W9 UPDATE-COMPOSE, W9-6 Q5)"


def test_the_w9_6_lab_files_are_not_shipped() -> None:
    for rel in W9_6_LAB_ONLY:
        assert (ROOT / rel).is_file(), f"{rel} is gone: the list here is stale"
        assert not _shipped(rel), f"{rel} is now on the image allowlist: add it to UPDATE_CONFIG_PATHS"
    assert not set(W9_6_LAB_ONLY) & set(_config_paths())
