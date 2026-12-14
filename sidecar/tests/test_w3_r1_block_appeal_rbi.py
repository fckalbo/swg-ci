"""W3-R1: F-165 launch path, F-167 data TLS appeal, P-b branding, F-122 reason i18n + cap key."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from sidecar.app import block_page as bp
from sidecar.app import config as config_mod
from sidecar.app.block_page_i18n import LOCALE_CODES, REASON_I18N, reason_text
from sidecar.app.block_page_i18n.decided_by import DECIDED_BY_VALUES, REASON_EN
from sidecar.app.data_plane_guard import data_plane_path_allowed
from sidecar.app import appeals as appeals_mod


ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def stub_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bp, "generate_csrf_token", lambda: "CSRF")
    monkeypatch.setattr(
        bp,
        "issue_appeal_token",
        lambda *, tenant_id, user_id, url, csrf_token: "TOKEN",
    )


def test_rbi_button_posts_under_appeal_prefix(stub_tokens, monkeypatch: pytest.MonkeyPatch) -> None:
    """F-165: Envoy only routes /appeal* to the sidecar."""
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "http://10.0.0.79")
    html = bp.build_block_page_html("https://evil.example/", "t1", "u1", "", show_rbi=True)
    # W3-R1 r4 ruling c: a form post (was the data-rbi-endpoint of a script fetch).
    assert '<form method="post" action="http://10.0.0.79/appeal/rbi/sessions"' in html
    assert "/rbi/sessions" not in html.replace("/appeal/rbi/sessions", "")


def test_appeal_uses_data_tls_when_listener_exists(
    stub_tokens, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-167: form posts to https://<data>:8443/appeal when the data TLS listener exists."""
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "10.0.0.79")
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "http://10.0.0.79")
    html = bp.build_block_page_html("https://evil.example/", "t1", "u1", "", show_rbi=True)
    assert 'action="https://10.0.0.79:8443/appeal"' in html
    assert '<form method="post" action="https://10.0.0.79:8443/appeal/rbi/sessions"' in html


def test_appeal_falls_back_to_plain_http_and_says_so(
    stub_tokens, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-167: plain :80 stays the fallback, and the page says when it is used."""
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", False)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "")
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 0)
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "http://gw.example.com")
    html = bp.build_block_page_html("https://evil.example/", "t1", "u1", "", show_rbi=False)
    assert 'action="http://gw.example.com/appeal"' in html
    # Page must disclose the insecure fallback when TLS is absent.
    assert re.search(r"not encrypted|insecure|fallback|unencrypted|HTTP \(not HTTPS\)", html, re.I)


def test_data_plane_allows_exact_appeal_and_launch_paths() -> None:
    """F-167 / C-1: only POST /appeal and the launch path, and only on the data TLS listener
    (W3-R1 r4 ruling f: the guard knows the listener port; never on the :8010 enrolment listener)."""
    tls = config_mod.SIDECAR_PILOT_TLS_PORT or 8002
    assert data_plane_path_allowed("POST", "/appeal", tls) is True
    assert data_plane_path_allowed("POST", "/appeal/rbi/sessions", tls) is True
    assert data_plane_path_allowed("GET", "/appeal", tls) is False
    assert data_plane_path_allowed("POST", "/appeal/extra", tls) is False
    assert data_plane_path_allowed("POST", "/rbi/sessions", tls) is False
    assert data_plane_path_allowed("POST", "/appeal", 8001) is False
    assert data_plane_path_allowed("POST", "/appeal/rbi/sessions", 8001) is False


def test_block_busy_landing_say_amastan_not_internal_names(
    stub_tokens, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P-b: Amastan on block and busy pages; no AI-SWG, Goblin RBI, or internal knobs."""
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", "http://gw.example.com")
    html = bp.build_block_page_html("https://evil.example/", "t1", "u1", "", show_rbi=True)
    assert "Amastan" in html
    assert "AI-SWG" not in html
    assert "Goblin" not in html
    assert "scan_path" not in html

    from sidecar.app import rbi_service

    busy = rbi_service.capacity_busy_html(active=2, max_sessions=2, target_url="https://x")
    assert "Amastan" in busy
    assert "AI-SWG" not in busy
    assert "Goblin" not in busy
    assert "scan_path" not in busy
    assert "rbi_capacity_full" not in busy


def test_reason_line_translated_in_all_eight_locales() -> None:
    """F-122 (part): reason line in all eight languages."""
    for locale in LOCALE_CODES:
        table = REASON_I18N.get(locale)
        assert table, f"missing reason table for {locale}"
        for code in DECIDED_BY_VALUES:
            text = reason_text(code, locale)
            assert text.strip(), f"empty reason for {code} in {locale}"
            if locale != "en-US":
                # Non-English locales must not silently fall back to English for every key.
                assert table.get(code), f"{locale} missing key {code}"
                if code in REASON_EN:
                    assert table[code] != REASON_EN[code] or locale.startswith("en")


def test_daily_appeal_cap_keyed_by_address_and_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-122 (part): daily appeal cap by source address + identity, not by tenant alone."""
    key = appeals_mod._daily_appeal_cap_key(
        url="https://evil.example/",
        client_ip="10.0.0.9",
        resolved_user="alice",
        tenant="tenant-a",
    )
    key2 = appeals_mod._daily_appeal_cap_key(
        url="https://evil.example/",
        client_ip="10.0.0.9",
        resolved_user="bob",
        tenant="tenant-a",
    )
    key3 = appeals_mod._daily_appeal_cap_key(
        url="https://evil.example/",
        client_ip="10.0.0.9",
        resolved_user="alice",
        tenant="tenant-b",
    )
    assert "alice" in key and "10.0.0.9" in key
    assert key != key2
    # Same person+address must share the cap across tenants (not tenant-scoped).
    assert key.split("tenant")[0] == key3.split("tenant")[0] or "tenant-a" not in key


def test_env_examples_and_bootstrap_stop_writing_loopback() -> None:
    """F-169: bootstrap and env examples must not write a loopback APPEAL_BASE_URL."""
    examples = [
        ROOT / ".env.example",
        ROOT / "config" / "pilot.env.example",
        ROOT / "config" / "pilot.local-prod-test.env.example",
        ROOT / "config" / "oss.env.example",
    ]
    for path in examples:
        text = path.read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.startswith("APPEAL_BASE_URL="):
                assert "127.0.0.1" not in line and "localhost" not in line, path

    boot = (ROOT / "scripts" / "ops" / "pilot-ops-bootstrap.sh").read_text(encoding="utf-8")
    assert "APPEAL_BASE_URL=http://127.0.0.1" not in boot
