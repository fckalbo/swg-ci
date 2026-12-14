"""Phase 4 / X4: SWG_SIDECAR_ROLE mount + leader gating."""

from __future__ import annotations

import pytest

from sidecar.app import config as config_mod
from sidecar.app import sidecar_role as roles


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("", "all"),
        ("ALL", "all"),
        ("classify", "classify"),
        ("control", "control"),
        ("jobs", "jobs"),
        ("nope", "all"),
    ],
)
def test_normalize_role(raw, expected, monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_SIDECAR_ROLE", raw)
    assert roles.normalize_role() == expected


def test_classify_skips_control_and_leader(monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_SIDECAR_ROLE", "classify")
    assert roles.mounts_group("classify") is True
    assert roles.mounts_group("control") is False
    assert roles.runs_leader_jobs() is False


def test_control_keeps_admin_and_is_leader_candidate(monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_SIDECAR_ROLE", "control")
    assert roles.mounts_group("control") is True
    assert roles.mounts_group("classify") is True  # control may still classify locally
    assert roles.runs_leader_jobs() is True  # fallback leader: a and b both compete


def test_jobs_only_health_and_leader(monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_SIDECAR_ROLE", "jobs")
    assert roles.mounts_group("control") is False
    assert roles.mounts_group("classify") is False
    assert roles.mounts_group("health") is True
    assert roles.runs_leader_jobs() is True


def test_all_keeps_legacy(monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_SIDECAR_ROLE", "")
    assert roles.mounts_group("control") is True
    assert roles.mounts_group("classify") is True
    assert roles.runs_leader_jobs() is True
