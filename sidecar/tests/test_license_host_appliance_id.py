"""The licence identity adopts the host appliance id Setup created (SWG_APPLIANCE_ID).

Break-glass bundles name that id, so it must equal the licence deployment_id.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from sidecar.app import config
from sidecar.app.licensing import identity

_REPO_LEFTOVER = Path(__file__).resolve().parents[2] / "secrets" / "box-private.pem"


@pytest.fixture(autouse=True)
def _box_key_path_in_tmp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Never let identity helpers touch the repo or the appliance default path."""
    monkeypatch.setattr(config, "BOX_PRIVATE_KEY_PATH", str(tmp_path / "box-private.pem"))


def test_new_identity_uses_host_appliance_id(monkeypatch):
    monkeypatch.setattr(config, "SWG_APPLIANCE_ID", "dep-0123456789abcdef")
    assert identity._new_identity_doc()["deployment_id"] == "dep-0123456789abcdef"
    assert not _REPO_LEFTOVER.exists()


def test_new_identity_random_without_host_id(monkeypatch):
    monkeypatch.setattr(config, "SWG_APPLIANCE_ID", "")
    dep = identity._new_identity_doc()["deployment_id"]
    assert re.fullmatch(r"dep-[0-9a-f]{16}", dep)
    assert not _REPO_LEFTOVER.exists()


def test_malformed_host_id_ignored(monkeypatch):
    for bad in ("dep-local", "dep-0123456789ABCDEF", "x" * 20, "dep-0123456789abcdef0"):
        monkeypatch.setattr(config, "SWG_APPLIANCE_ID", bad)
        assert identity.host_appliance_id() == ""
        assert identity._new_identity_doc()["deployment_id"] != bad
    assert not _REPO_LEFTOVER.exists()
