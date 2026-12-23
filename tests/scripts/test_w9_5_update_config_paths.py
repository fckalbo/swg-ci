"""W9 UPDATE-COMPOSE for W9-5: an update ships the PagerDuty files W9-5 adds (docs/design/w9-1-siem-tls.md §14.17).

W9-5 adds ``compose/modules/alertmanager-pagerduty.yml`` (watched: under ``compose/``), which
``lib-modules.sh`` appends to the Community, standard and HA argv. It bind-mounts
``monitoring/alertmanager/alertmanager.pagerduty.yml.tpl`` and needs the
``scripts/render-alertmanager-config.sh`` W9-5 changed: neither is watched, but an updated box with the
new compose and a missing template gets a directory at the mount source, so both ship too.

* Each of them is on the image allowlist and in ``UPDATE_CONFIG_PATHS``.
* The real guard of ``build-update-bundle.sh`` passes on this tree (it stops on a forgotten watched
  file: ``update_config_path_missing:<file>``). Only the guard runs: nothing is copied or signed.
* That an updated box then renders the same services as a fresh image, with the argv ``update apply``
  rebuilds, is W9-1's ``test_w9_update_compose_set.py`` (ruling W9-5 Q17).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from test_w9_update_compose_set import _config_paths  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "scripts/release/build-update-bundle.sh"
ALLOWLIST = ROOT / "packaging/image/amastan-source-paths.txt"
W9_5_SHIPPED = (
    "compose/modules/alertmanager-pagerduty.yml",
    "monitoring/alertmanager/alertmanager.pagerduty.yml.tpl",
    "scripts/render-alertmanager-config.sh",
    "docker-compose.yml",
    "scripts/appliance/lib-modules.sh",
    "compose/overlays/mgmt-egress.yml",
)


def _shipped(rel: str) -> bool:
    entries = [line.strip() for line in ALLOWLIST.read_text(encoding="utf-8").splitlines()]
    entries = [e for e in entries if e and not e.startswith("#")]
    return any(rel == e or (e.endswith("/") and rel.startswith(e)) for e in entries)


def test_the_update_ships_the_w9_5_files() -> None:
    listed = set(_config_paths())
    for rel in W9_5_SHIPPED:
        assert (ROOT / rel).is_file(), f"{rel} is gone: the list here is stale"
        assert _shipped(rel), f"{rel} is not on the image allowlist: the classification here is stale"
        assert rel in listed, f"update bundle does not ship {rel} (W9 UPDATE-COMPOSE)"


def test_the_bundle_guard_passes_on_this_tree() -> None:
    text = BUNDLE.read_text(encoding="utf-8")
    head = 'REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"'
    call = "\nupdate_config_paths_guard\n"
    assert head in text and text.count(call) == 1, "build-update-bundle.sh: REPO_ROOT line or guard call moved"
    # The script up to its guard call, on this tree; the rest (copy, sign) never runs.
    guard_only = text.replace(head, f"REPO_ROOT={str(ROOT)!r}", 1).split(call)[0] + call + "echo GUARD_OK\n"
    proc = subprocess.run(
        ["bash", "-s", "--", "--export-dir", str(ROOT), "--out", str(ROOT), "--edition", "community", "--release-version", "9.9.9"],
        input=guard_only, cwd=ROOT, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert proc.returncode == 0 and "GUARD_OK" in proc.stdout, proc.stderr[-2000:]
    assert "update_config_path_" not in proc.stderr, proc.stderr[-2000:]

