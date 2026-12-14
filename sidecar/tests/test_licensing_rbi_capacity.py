"""RBI pool cap derives from SKU env and optional licence feature_limits."""

from __future__ import annotations

from sidecar.app import config as config_mod
from sidecar.app.licensing.rbi_capacity import effective_rbi_max_sessions
from sidecar.app.licensing.schema import LicenseContext, LicensePayload, LicenseStatus


def test_effective_rbi_max_sessions_uses_sku_env(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 4)
    monkeypatch.setattr(config_mod, "GOBLIN_LICENCE_MAX_SESSIONS", 10)
    assert effective_rbi_max_sessions() == 4


def test_effective_rbi_max_sessions_community_sku_ten(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 10)
    monkeypatch.setattr(config_mod, "GOBLIN_LICENCE_MAX_SESSIONS", 10)
    assert effective_rbi_max_sessions() == 10


def test_effective_rbi_max_sessions_honours_licence_feature_limit(monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 4)
    monkeypatch.setattr(config_mod, "GOBLIN_LICENCE_MAX_SESSIONS", 10)
    from sidecar.app.licensing import store as lic_store

    lic_store._cache = LicenseContext(
        status=LicenseStatus.ACTIVE,
        payload=LicensePayload(
            lic_id="lic-1",
            issued_at=1,
            expires_at=9999999999,
            feature_limits={"rbi_sessions_max": 2},
        ),
    )
    assert effective_rbi_max_sessions() == 2