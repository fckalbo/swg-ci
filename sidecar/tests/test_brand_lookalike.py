"""Brand lookalike / digit-homoglyph gate."""

from __future__ import annotations

import pytest

from sidecar.app.policy import brand_lookalike as bl


@pytest.fixture(autouse=True)
def _reset_brands_cache(monkeypatch):
    monkeypatch.setattr("sidecar.app.config.BRAND_LOOKALIKE_ENABLED", True)
    monkeypatch.setattr("sidecar.app.config.BRAND_LOOKALIKE_BRANDS", "")
    monkeypatch.setattr("sidecar.app.config.BRAND_LOOKALIKE_MIN_LABEL_LEN", 5)
    bl.clear_brands_cache()
    yield
    bl.clear_brands_cache()


def test_digit_typo_google_blocked():
    assert bl.match_brand_lookalike("g00gle.com") == "google"
    assert bl.match_brand_lookalike("www.g00gle.com") == "google"
    assert bl.lookalike_block_reason("g00gle.com") == "brand_lookalike"


def test_digit_typo_microsoft_blocked():
    assert bl.match_brand_lookalike("micros0ft.com") == "microsoft"
    assert bl.match_brand_lookalike("www.micros0ft.com") == "microsoft"


def test_true_brand_apex_not_lookalike():
    assert bl.match_brand_lookalike("google.com") is None
    assert bl.match_brand_lookalike("www.google.com") is None
    assert bl.match_brand_lookalike("mail.google.com") is None
    assert bl.match_brand_lookalike("microsoft.com") is None
    assert bl.match_brand_lookalike("login.microsoft.com") is None


def test_official_google_cctld_not_lookalike():
    """google.dz is Google Algeria, not a google.com lookalike."""
    assert bl.match_brand_lookalike("google.dz") is None
    assert bl.match_brand_lookalike("www.google.dz") is None
    assert bl.match_brand_lookalike("accounts.google.dz") is None
    assert bl.match_brand_lookalike("google.fr") is None
    assert bl.match_brand_lookalike("accounts.google.co.uk") is None


def test_unofficial_google_tld_still_lookalike():
    assert bl.match_brand_lookalike("google.tk") == "google"
    assert bl.match_brand_lookalike("g00gle.dz") == "google"
    assert bl.match_brand_lookalike("g00gle.com") == "google"


def test_edit_distance_one():
    assert bl.match_brand_lookalike("googgle.com") == "google"
    assert bl.match_brand_lookalike("microsft.com") == "microsoft"


def test_unrelated_domain_ok():
    assert bl.match_brand_lookalike("example.com") is None
    assert bl.match_brand_lookalike("notgoogle.com") is None


def test_punycode_skipped():
    assert bl.match_brand_lookalike("xn--pple-43d.com") is None


def test_disabled(monkeypatch):
    monkeypatch.setattr("sidecar.app.config.BRAND_LOOKALIKE_ENABLED", False)
    bl.clear_brands_cache()
    assert bl.match_brand_lookalike("g00gle.com") is None


def test_normalize_digit_map():
    assert bl.normalize_brand_label("g00gle") == "google"
    assert bl.normalize_brand_label("micros0ft") == "microsoft"
