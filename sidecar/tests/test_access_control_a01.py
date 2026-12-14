"""A0.1 expiry / recurse + A1 GroupRef kind unit tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sidecar.app.access.models import AccessGrant, GroupRef
from sidecar.app.access.resolve import grant_expired
from sidecar.app.access.store import validate_valid_until


def test_group_ref_keycloak_kind():
    assert GroupRef.from_dict({"kind": "keycloak", "id": "abc"}).kind == "keycloak"


def test_grant_expired_respects_enforce_flag():
    past = (datetime.now(UTC) - timedelta(days=1)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    g = AccessGrant.from_dict(
        {
            "grant_id": "g1",
            "group_ref": {"kind": "local", "id": "lg"},
            "system_ref": {"kind": "private_app", "id": "hr"},
            "valid_until": past,
        }
    )
    assert grant_expired(g, enforce=False) is False
    assert grant_expired(g, enforce=True) is True


def test_validate_valid_until_rejects_beyond_30d(monkeypatch):
    monkeypatch.setattr(
        "sidecar.app.access.store.config.ACCESS_VALID_UNTIL_MAX_DAYS",
        30,
        raising=False,
    )
    far = (datetime.now(UTC) + timedelta(days=45)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with pytest.raises(ValueError, match="within 30"):
        validate_valid_until(far)


def test_validate_valid_until_accepts_near_horizon(monkeypatch):
    monkeypatch.setattr(
        "sidecar.app.access.store.config.ACCESS_VALID_UNTIL_MAX_DAYS",
        30,
        raising=False,
    )
    near = (datetime.now(UTC) + timedelta(days=7)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    out = validate_valid_until(near)
    assert out is not None
    assert out.endswith("Z")


def test_validate_valid_until_none():
    assert validate_valid_until(None) is None
    assert validate_valid_until("  ") is None
