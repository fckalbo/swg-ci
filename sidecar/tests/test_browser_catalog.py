"""Allowlisted browser catalog, inventory, policy, and deploy targeting."""

from __future__ import annotations

from pathlib import Path

import pytest

from sidecar.app.browser_catalog.catalog import ALLOWED_BROWSER_IDS, catalog_public, get_entry
from sidecar.app.browser_catalog.deploy import available_software, package_url, software_for_device
from datetime import datetime, timedelta, timezone

from sidecar.app.browser_catalog.inventory import fleet_summary, normalize_installed
from sidecar.app.browser_catalog.reachability import (
    classify_windows_endpoints,
    format_heartbeat_label,
    is_windows_os,
    unreachable_detail,
)
from sidecar.app.notifications.catalog import EVENT_CATALOG, render_summary
from sidecar.app.browser_catalog.packages import sanitize_version, save_upload
from sidecar.app.browser_catalog.policy import browser_policy_keys
from sidecar.app.browser_catalog.store import (
    add_device_browser,
    load_device_overlay,
    reset_memory_store,
    save_device_overlay,
)


def test_catalog_is_tiny_allowlist() -> None:
    ids = {item["id"] for item in catalog_public()}
    assert ids == set(ALLOWED_BROWSER_IDS)
    assert "opera" not in ids
    assert get_entry("edge").deployable is False
    assert get_entry("brave").upload_only is True
    assert get_entry("chrome").official_url.endswith(".msi")
    assert "firefox-esr-msi" in get_entry("firefox").official_url


def test_normalize_installed_drops_unknowns() -> None:
    rows = normalize_installed(
        [
            {"id": "chrome", "version": "131.0.6778.86"},
            {"id": "opera", "version": "1"},
            {"id": "CHROME", "version": "dup"},
            {"id": "edge", "version": "120"},
            "bad",
        ]
    )
    assert rows == [
        {"id": "chrome", "version": "131.0.6778.86"},
        {"id": "edge", "version": "120"},
    ]


def test_fleet_summary_counts_devices() -> None:
    summary = fleet_summary(
        [
            {"installed_browsers": [{"id": "edge"}, {"id": "chrome"}]},
            {"installed_browsers": [{"id": "edge"}]},
            {"installed_browsers": [{"id": "opera"}]},
        ]
    )
    assert summary["edge"] == 2
    assert summary["chrome"] == 1
    assert summary["firefox"] == 0
    assert summary["brave"] == 0


def test_policy_includes_firefox_and_brave() -> None:
    keys = browser_policy_keys(gateway=True)
    assert keys["edge"]["ProxySettings"] == 1
    assert keys["edge"]["DnsOverHttpsMode"] == "off"
    assert keys["chrome"]["DnsOverHttpsMode"] == "off"
    assert keys["firefox"]["DnsOverHttpsMode"] == "off"
    assert "Enabled" in keys["firefox"]["DNSOverHTTPS"]
    assert keys["brave"]["DnsOverHttpsMode"] == "off"
    off = browser_policy_keys(gateway=False)
    assert off["edge"]["ProxySettings"] == 0


def test_software_for_device_requires_ready_hash() -> None:
    deploy = {"browser_ids": ["chrome", "edge", "opera"], "target": "all", "device_ids": []}
    packages = [
        {"browser_id": "chrome", "version": "fetched-1", "sha256": "abc", "ready": True},
        {"browser_id": "firefox", "version": "x", "sha256": "def", "ready": False},
    ]
    rows = software_for_device(
        deploy=deploy,
        packages=packages,
        device_id="dev-1",
        public_base="http://192.168.122.79:8010",
    )
    assert rows == [
        {
            "id": "chrome",
            "version": "fetched-1",
            "sha256": "abc",
            "url": "http://192.168.122.79:8010/pilot/packages/chrome/fetched-1",
            # W7 row 14: every row says its platform (bound by the OS-bound signature).
            "os": "windows",
            "format": "msi",
            "arch": "amd64",
        }
    ]


def test_software_target_devices_skips_others() -> None:
    deploy = {"browser_ids": ["chrome"], "target": "devices", "device_ids": ["win11-01"]}
    packages = [{"browser_id": "chrome", "version": "v1", "sha256": "h", "ready": True}]
    assert software_for_device(deploy=deploy, packages=packages, device_id="other") == []
    assert len(software_for_device(deploy=deploy, packages=packages, device_id="win11-01")) == 1


def test_software_overlay_merges_when_not_in_tenant_target() -> None:
    deploy = {"browser_ids": ["chrome"], "target": "devices", "device_ids": ["win11-01"]}
    packages = [
        {"browser_id": "chrome", "version": "v1", "sha256": "h", "ready": True},
        {"browser_id": "firefox", "version": "esr", "sha256": "f", "ready": True},
    ]
    rows = software_for_device(
        deploy=deploy,
        packages=packages,
        device_id="other",
        extra_ids=["firefox", "opera", "edge"],
    )
    assert [r["id"] for r in rows] == ["firefox"]


def test_available_software_ready_only() -> None:
    packages = [
        {"browser_id": "chrome", "version": "v1", "sha256": "h", "ready": True},
        {"browser_id": "firefox", "version": "esr", "sha256": "f", "ready": False},
        {"browser_id": "brave", "version": "b", "sha256": "", "ready": True},
    ]
    rows = available_software(packages)
    assert [r["id"] for r in rows] == ["chrome"]


@pytest.mark.asyncio
async def test_device_overlay_roundtrip() -> None:
    reset_memory_store()
    assert await load_device_overlay("global", "d1") == []
    assert await add_device_browser("global", "d1", "chrome") == ["chrome"]
    assert await add_device_browser("global", "d1", "chrome") == ["chrome"]
    assert await save_device_overlay("global", "d1", ["firefox", "opera"]) == ["firefox", "opera"]
    reset_memory_store()


def test_package_url_relative_without_base() -> None:
    assert package_url("firefox", "esr") == "/pilot/packages/firefox/esr"


def test_fleet_keeps_recent_windows_only() -> None:
    now = datetime(2026, 10, 21, 21, 0, tzinfo=timezone.utc)
    docs = [
        {
            "hostname": "WIN11-01",
            "os": "windows",
            "status": "active",
            "last_heartbeat": now - timedelta(minutes=2),
        },
        {
            "hostname": "WIN11-01",
            "os": "Windows 11",
            "status": "active",
            "last_heartbeat": now - timedelta(minutes=3),
            "device_id": "second-token",
        },
        {
            "hostname": "diplomacy-smoke",
            "os": "linux",
            "status": "active",
            "last_heartbeat": now - timedelta(minutes=1),
        },
        {
            "hostname": "WinVM01",
            "os": "windows",
            "status": "revoked",
            "last_heartbeat": now - timedelta(minutes=1),
        },
        {
            "hostname": "STALE-WIN",
            "os": "windows",
            "status": "active",
            "last_heartbeat": now - timedelta(hours=2),
        },
    ]
    reachable, missing = classify_windows_endpoints(docs, now=now, window_seconds=900)
    hosts = [d["hostname"] for d in reachable]
    assert hosts == ["WIN11-01", "WIN11-01"]
    assert [d["hostname"] for d in missing] == ["STALE-WIN"]
    assert not is_windows_os("linux")
    assert "STALE-WIN" in unreachable_detail(missing)
    assert format_heartbeat_label(now).endswith("UTC")


def test_endpoint_unreachable_catalog() -> None:
    assert "endpoint.unreachable" in EVENT_CATALOG
    assert render_summary("endpoint.unreachable", {"detail": "WIN11-01 (last never)"}) == (
        "Windows endpoint unreachable: WIN11-01 (last never)"
    )


def test_sanitize_version_strips_path() -> None:
    assert ".." not in sanitize_version("../evil v1")
    assert "/" not in sanitize_version("a/b")


@pytest.mark.asyncio
async def test_save_upload_hashes_and_rejects_non_msi(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reset_memory_store()
    monkeypatch.setattr("sidecar.app.browser_catalog.packages.packages_dir", lambda: tmp_path)
    monkeypatch.setattr("sidecar.app.config.BROWSER_PACKAGES_DIR", str(tmp_path))
    with pytest.raises(ValueError, match="MSI"):
        await save_upload("global", "chrome", "chrome.exe", b"not-msi")
    rec = await save_upload("global", "chrome", "chrome.msi", b"msi-bytes")
    assert rec["ready"] is True
    assert rec["sha256"]
    assert rec["size"] == 9
    assert (tmp_path / "chrome" / rec["filename"]).is_file()
    reset_memory_store()
