"""W9 UPDATE-COMPOSE for W9-2 (ruling W9-2 R5 item 4): the update bundle lists every watched file W9-2 changes.

W9-2 changes two files an update must ship (watched: on the image allowlist and a compose file or a
stack-start helper, docs/design/w9-1-siem-tls.md §14.17): ``docker-compose.yml`` (the profiled
``metrics-push`` service and its WAL volume) and ``scripts/release/lib-community-compose.sh`` (the
``--profile metrics-push`` switch). ``docker-compose.lab-appliance.yml`` and the HA helper
``scripts/appliance/apply-metrics-push.sh`` are lab files the image does not ship. The bundle guard that
copies the list into ``config/`` and refuses a forgotten file lands with W9-1.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "scripts/release/build-update-bundle.sh"
ALLOWLIST = ROOT / "packaging/image/amastan-source-paths.txt"
W9_2_SHIPPED = ("docker-compose.yml", "scripts/release/lib-community-compose.sh")
W9_2_LAB_ONLY = ("docker-compose.lab-appliance.yml", "scripts/appliance/apply-metrics-push.sh")


def _config_paths() -> list[str]:
    m = re.search(r"(?ms)^UPDATE_CONFIG_PATHS=\((.*?)\)", BUNDLE.read_text(encoding="utf-8"))
    assert m, "build-update-bundle.sh: no UPDATE_CONFIG_PATHS=( ... ) list"
    words = [line.split("#", 1)[0] for line in m.group(1).splitlines()]
    return [w.strip("'\"") for line in words for w in line.split()]


def _shipped(rel: str) -> bool:
    entries = [line.strip() for line in ALLOWLIST.read_text(encoding="utf-8").splitlines()]
    entries = [e for e in entries if e and not e.startswith("#")]
    return any(rel == e or (e.endswith("/") and rel.startswith(e)) for e in entries)


def test_w9_2_compose_files_are_in_the_update_config_paths() -> None:
    listed = set(_config_paths())
    for rel in W9_2_SHIPPED:
        assert _shipped(rel), f"{rel} is not on the image allowlist: the classification here is stale"
        assert rel in listed, f"update bundle does not ship {rel} (W9 UPDATE-COMPOSE)"


def test_w9_2_lab_files_are_not_shipped() -> None:
    for rel in W9_2_LAB_ONLY:
        assert not _shipped(rel), f"{rel} is now on the image allowlist: add it to UPDATE_CONFIG_PATHS"
    assert not set(W9_2_LAB_ONLY) & set(_config_paths())
