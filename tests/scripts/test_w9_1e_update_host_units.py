"""W9-1e R4h: an in-place update (r1.1.0 -> W9) refreshes the host files the egress needs.

Design: docs/design/w9-1-siem-tls.md §14.16. Written before the code: must fail on the base.
Guards that pass before by design say so in their docstring.

Today an update installs only the manifest's ``config_paths`` (empty:
``scripts/release/build-update-bundle.sh:277``) and the Wasm filter under /opt/amastan, then runs
``systemctl restart amastan-stack`` (``cmd/amastan-priv/live.go:569-582``). No host unit,
``/usr/local/sbin/amastan-stack-up`` or firewall rule is refreshed, so the new baseline drop,
``RuntimeDirectory=amastan/egress`` and the overlay-aware stack start never reach the box.

- The bundle ships the W9 host files through ``config_paths``.
- The update's restart (all four ``deps.StackRestart`` in ``update_live.go``) first installs the
  units and stack-up from /opt/amastan as ``01-install-amastan-host.sh:273,291-302`` does, then
  ``daemon-reload``, then ``try-restart amastan-host-firewall.service``; any failure is returned,
  so the update fails (and Apply's automatic rollback runs).
- Rollback restores the previous sources (they are ``config_paths``, kept in the rollback point
  like every config file) and its restart re-installs the units from them.
- The image ships ``compose/overlays/``.

These are static checks on the Go and shell sources: a Go test that calls the new functions would
not compile before the code and would take every existing test of its package down with it. The
live box check is Lab G.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "scripts/release/build-update-bundle.sh"
PRIV = ROOT / "appliance-cli/cmd/amastan-priv"
UPDATE_LIVE = PRIV / "update_live.go"
UPDATE_PKG = ROOT / "appliance-cli/internal/update"
INSTALL = ROOT / "packaging/image/scripts/01-install-amastan-host.sh"
ALLOWLIST = ROOT / "packaging/image/amastan-source-paths.txt"
ARCHIVE_LIB = ROOT / "scripts/productization/image/lib-amastan-source-archive.sh"

# Sources under /opt/amastan the update must ship (config_paths are files, not directories).
UPDATE_FILES = [
    "packaging/host/firewall/amastan-host-firewall.sh",
    "packaging/host/firewall/amastan-egress-state-write",
    "packaging/host/firewall/amastan-host-firewall-check.service",
    "packaging/host/firewall/amastan-host-firewall-check.timer",
    "packaging/host/firewall/docker.service.d-amastan-host-firewall.conf",
    "packaging/host/firewall/amastan-stack.service.d-amastan-host-firewall.conf",
    "packaging/image/files/amastan-host-firewall.service",
    "packaging/image/files/amastan-stack.service",
    "packaging/image/files/amastan-stack-up",
    "compose/overlays/mgmt-egress.yml",
    # The overlay names siem-exporter, which only the new base file defines, and the exporter's
    # required env_file is written by the new prepare library (§12.6).
    "docker-compose.yml",
    "scripts/appliance/stack-prepare/lib-stack-prepare.sh",
]

# Host targets the restart installs, as 01-install-amastan-host.sh:273,291-302 does.
HOST_TARGETS = [
    "/usr/local/sbin/amastan-stack-up",
    "/etc/systemd/system/amastan-stack.service",
    "/etc/systemd/system/amastan-host-firewall.service",
    "/etc/systemd/system/amastan-host-firewall-check.service",
    "/etc/systemd/system/amastan-host-firewall-check.timer",
    "/etc/systemd/system/docker.service.d/10-amastan-host-firewall.conf",
    "/etc/systemd/system/amastan-stack.service.d/10-amastan-host-firewall.conf",
]


def _go_sources(d: Path) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(d.glob("*.go")) if not p.name.endswith("_test.go"))


def _func_body(src: str, name: str) -> str:
    m = re.search(r"(?ms)^func " + re.escape(name) + r"\(\) error \{\n(.*?)^\}", src)
    assert m, f"func {name}() error is not defined"
    return m.group(1)


# ---------- item 2a: the bundle ships the host files ----------


def test_the_update_bundle_ships_the_w9_host_files() -> None:
    text = BUNDLE.read_text(encoding="utf-8")
    assert '"config_paths": []' not in text, "config_paths is still empty: no host file ever reaches an updated box"
    missing = [p for p in UPDATE_FILES if p not in text]
    assert not missing, f"build-update-bundle.sh does not ship: {missing}"
    assert re.search(r'\$BUNDLE/config/', text) and re.search(r"cp\b[^\n]*\$BUNDLE/config/", text), (
        "each shipped file is copied to config/<path> in the bundle (installConfigAndWasm reads it there)"
    )


@pytest.mark.parametrize("rel", UPDATE_FILES)
def test_every_shipped_host_file_exists_in_the_tree(rel: str) -> None:
    """Guard for the files that exist already; fails for the two W9-1 adds (the overlay and the
    state writer) until the code."""
    assert (ROOT / rel).is_file(), f"{rel} is not in the tree"


# ---------- item 2b: the update's restart installs, reloads, try-restarts ----------


def test_every_update_restart_refreshes_the_host_units_first() -> None:
    text = UPDATE_LIVE.read_text(encoding="utf-8")
    sets = re.findall(r"deps\.StackRestart = (.*)", text)
    assert len(sets) == 4, f"apply, stage, rollback and boot recover: {sets}"
    assert all("liveUpdateStackRestart" in s for s in sets), f"an update restart skips the host units: {sets}"


def test_the_update_restart_order_and_errors() -> None:
    src = _go_sources(PRIV)
    body = _func_body(src, "liveUpdateStackRestart")
    refresh = body.find("liveRefreshHostUnits()")
    restart = body.find("liveStackRestart()")
    assert 0 <= refresh < restart, "host units first, then systemctl restart amastan-stack"
    assert re.search(r"if err := liveRefreshHostUnits\(\); err != nil \{\s*return", body), "a failure fails the update"


def test_the_host_unit_refresh_installs_then_reloads_then_try_restarts() -> None:
    body = _func_body(_go_sources(PRIV), "liveRefreshHostUnits")
    for t in HOST_TARGETS:
        assert t in body, f"not installed: {t}"
    last_install = max(body.find(t) for t in HOST_TARGETS)
    exec_bits = [m.start() for m in re.finditer(r"0o755", body)]
    reload_ = body.find('"daemon-reload"')
    try_restart = body.find('"try-restart"')
    unit = body.find('"amastan-host-firewall.service"', try_restart)
    assert exec_bits, "the shipped firewall script and state writer get 0755 back (installConfigAndWasm writes 0640)"
    assert last_install < reload_ < try_restart < unit, "install, daemon-reload, try-restart amastan-host-firewall.service"
    assert "_ = priv.Command" not in body and "|| true" not in body, "no command result is discarded"


def test_other_stack_restarts_stay_plain() -> None:
    """Guard (passes before by design): the address change and the Admin UI name keep the plain
    restart; only the update path refreshes host units."""
    for name in ("live.go", "live_address.go"):
        assert "liveStackRestart()" in (PRIV / name).read_text(encoding="utf-8"), name


# ---------- item 2c: rollback ----------


def test_rollback_restores_the_sources_before_its_restart() -> None:
    """Guard (passes before by design): restoreSlot (the config files, now the unit sources too)
    runs before the rollback's StackRestart, which is the refreshing one (previous test)."""
    text = (UPDATE_PKG / "rollback.go").read_text(encoding="utf-8")
    restore = text.find("restoreSlot(slot)")
    restart = text.find("deps.StackRestart()", restore)
    assert 0 <= restore < restart


def test_the_rollback_point_keeps_every_shipped_host_file() -> None:
    """installTargets() lists every config_paths entry, so the rollback point keeps the previous
    bytes of each unit source and of stack-up. Pinned on the bundle side (the paths it ships are
    plain relative files the install-root rules accept)."""
    text = BUNDLE.read_text(encoding="utf-8")
    for rel in UPDATE_FILES:
        assert rel in text and not rel.startswith(("/", "..")) and not rel.endswith("/"), rel
    targets = (UPDATE_PKG / "rollbackfiles.go").read_text(encoding="utf-8")
    assert "for _, raw := range m.ConfigPaths" in targets  # guard: every config path is a target


# ---------- item 3: the image ships compose/overlays/ ----------


def test_the_image_allowlist_ships_compose_overlays() -> None:
    proc = subprocess.run(
        ["bash", "-c", 'source "$1"; amastan_source_archive_paths', "bash", str(ARCHIVE_LIB)],
        env={**os.environ, "REPO_ROOT": str(ROOT), "DEFAULT_MANIFEST": str(ALLOWLIST)},
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr[-1500:]
    paths = proc.stdout.split()
    assert "compose/overlays/" in paths, "compose/overlays/ is not on the image allowlist"
    assert (ROOT / "compose/overlays/mgmt-egress.yml").is_file()
