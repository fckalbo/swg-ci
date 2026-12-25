"""W9 item 7 round 3 (RULINGS (CTO) W9 ITEM 7 ROUND 3, Q-HARDEN): of the host files 04-harden-os.sh
and 05-platform-support.sh install from /opt/amastan that changed since the base, the update
refreshes the two security files (sshd 40-amastan-hardening.conf, sysctl 99-amastan-hardening.conf)
where and with the mode the image gives them; the other fifteen are fresh images only, named on the
list --units-check reads. Every host file the image installs is refreshed or named."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/release"))
import update_config_paths as ucp  # noqa: E402

HARDEN = "packaging/image/scripts/04-harden-os.sh"
PLATFORM = "packaging/image/scripts/05-platform-support.sh"

# The ruling's two security files: source -> where 04-harden-os.sh installs it.
REFRESHED = {
    "packaging/image/files/sshd_config.d-amastan-hardening.conf": "/etc/ssh/sshd_config.d/40-amastan-hardening.conf",
    "packaging/image/files/sysctl.d-99-amastan-hardening.conf": "/etc/sysctl.d/99-amastan-hardening.conf",
}

# The ruling's fresh-images-only files (the release notes name them).
FRESH_IMAGES_ONLY = {
    "packaging/image/files/apt-conf.d-20auto-upgrades",
    "packaging/image/files/apt-conf.d-50unattended-upgrades",
    "packaging/image/files/apt-preferences.d-amastan-holds",
    "packaging/image/files/systemd-apt-daily.service.d-amastan-timeout.conf",
    "packaging/image/files/systemd-apt-daily-upgrade.service.d-amastan-timeout.conf",
    "packaging/image/files/journald.conf.d-90-amastan-log-cap.conf",
    "packaging/image/package-set.txt",
    "packaging/image/files/systemd/qemu-guest-agent.service.d/amastan-virt.conf",
    "packaging/image/files/systemd/open-vm-tools.service.d/amastan-virt.conf",
    "packaging/image/files/systemd/vgauth.service.d/amastan-virt.conf",
    "packaging/image/files/systemd/hv-fcopy-daemon.service.d/amastan-virt.conf",
    "packaging/image/files/systemd/hv-kvp-daemon.service.d/amastan-virt.conf",
    "packaging/image/files/systemd/hv-vss-daemon.service.d/amastan-virt.conf",
    "packaging/image/files/initramfs-tools-modules-amastan-storage",
    "packaging/image/files/cloud.cfg.d-99-amastan-datasource.cfg",
}


@pytest.mark.parametrize("src", sorted(REFRESHED))
def test_the_refresh_installs_the_security_file_where_and_as_the_image_does(src: str) -> None:
    dst = REFRESHED[src]
    assert dst in ucp.host_installs(ROOT).get(src, set()), f"the image no longer installs {src} at {dst}"
    text = (ROOT / HARDEN).read_text(encoding="utf-8")
    assert re.search(r'install -m 0644 "\$FILES_DIR/%s"' % re.escape(src.rsplit("/", 1)[1]), text), (
        f"{HARDEN} no longer installs {src} 0644"
    )
    assert (dst, 0o644) in ucp.refresh_installs(ROOT).get(src, set()), f"the refresh does not install {src} at {dst} 0644"
    assert src in ucp.listed(ROOT), f"{src} is refreshed, so the update ships it (UPDATE_CONFIG_PATHS)"


def test_the_other_harden_files_are_fresh_images_only() -> None:
    assert set(ucp.FRESH_IMAGES_ONLY) == FRESH_IMAGES_ONLY
    host, refreshed = ucp.host_installs(ROOT), ucp.refresh_installs(ROOT)
    for src in sorted(FRESH_IMAGES_ONLY):
        assert src in host, f"{src}: the image no longer installs it on the host"
        assert src not in refreshed, f"{src}: fresh images only, but the refresh installs it"
        assert ucp.FRESH_IMAGES_ONLY[src].strip(), f"{src}: no reason given"


def test_every_host_file_the_image_installs_is_refreshed_or_named() -> None:
    host, refreshed = ucp.host_installs(ROOT), ucp.refresh_installs(ROOT)
    named = set(ucp.REFRESH_NOT_NEEDED) | set(ucp.FRESH_IMAGES_ONLY)
    unnamed = sorted(s for s in host if s not in refreshed and s not in named and ucp.classify(s)[1] != "box-local")
    assert unnamed == [], f"neither refreshed nor named: {unnamed}"
    assert set(ucp.REFRESH_NOT_NEEDED).isdisjoint(ucp.FRESH_IMAGES_ONLY)
    assert ucp.units_coverage(ROOT) == []


def test_a_host_file_neither_refreshed_nor_named_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    src = "packaging/image/files/journald.conf.d-90-amastan-log-cap.conf"
    monkeypatch.delitem(ucp.FRESH_IMAGES_ONLY, src)
    problems = ucp.units_coverage(ROOT)
    assert any(p.startswith(f"update_host_file_unrefreshed:{src} ") for p in problems), problems


def test_a_fresh_images_only_file_the_image_dropped_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(ucp.FRESH_IMAGES_ONLY, "packaging/image/files/w97-gone.conf", "test")
    problems = ucp.units_coverage(ROOT)
    assert "update_host_file_named_stale:packaging/image/files/w97-gone.conf" in " ".join(problems), problems
