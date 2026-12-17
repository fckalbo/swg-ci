"""W5-SSO P3: the Health "Windows login (Kerberos)" row reflects the keytab custody check.

A keytab with the wrong mode or group, or readable by everyone, is a key exposure. The row
must not be OK in that case, even when the last Negotiate probe succeeded, and it must say why.
Uses a real keytab file under tmp_path (no mocked custody result).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from sidecar.app import admin_keycloak_kerberos as kk
from sidecar.app import config as config_mod
from sidecar.app import metrics_api

_FAKE_KEYTAB = b"\x05\x02" + b"\x00" * 64


@pytest.fixture
def kerberos_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    kdir = tmp_path / "kerberos"
    kdir.mkdir()
    os.chmod(kdir, 0o2750)
    keytab = kdir / "idp.keytab"
    keytab.write_bytes(_FAKE_KEYTAB)
    os.chmod(keytab, 0o640)
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    # The process gid stands in for the Kerberos group G (no root needed).
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_GID", os.getgid())
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_DIR", str(kdir))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_IDP_KEYTAB_PATH", str(keytab))

    async def last_probe():
        return {"ok": True, "probe_id": "spnego_probe"}

    async def config_meta():
        return {"configured": True}

    monkeypatch.setattr(kk, "_read_kerberos_last_probe", last_probe)
    monkeypatch.setattr(kk, "_read_kerberos_config_meta", config_meta)
    return {"dir": kdir, "keytab": keytab}


@pytest.mark.asyncio
async def test_safe_custody_and_probe_ok_is_healthy(kerberos_on):
    row = await metrics_api._kerberos_windows_login_health_row()
    assert row["status"] == "healthy", row
    assert row["detail"] == "spnego_probe ok"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "file_mode,dir_mode,gid_shift,fault",
    [
        (0o644, 0o2750, 0, "file_world_readable"),
        (0o600, 0o2750, 0, "file_mode_0600"),
        (0o640, 0o2755, 0, "dir_world_readable"),
        (0o640, 0o2750, 1, "file_group_"),
    ],
    ids=["world-readable-file", "wrong-file-mode", "world-readable-dir", "wrong-group"],
)
async def test_custody_fault_is_not_ok_even_when_probe_worked(
    kerberos_on, monkeypatch: pytest.MonkeyPatch, file_mode, dir_mode, gid_shift, fault
):
    os.chmod(kerberos_on["keytab"], file_mode)
    os.chmod(kerberos_on["dir"], dir_mode)
    if gid_shift:
        # Expected group G differs from the file's group: a wrong-group keytab.
        monkeypatch.setattr(config_mod, "SWG_KERBEROS_GID", os.getgid() + gid_shift)
    row = await metrics_api._kerberos_windows_login_health_row()
    assert row["status"] == "unhealthy", row
    assert row["detail"].startswith("keytab_custody_fault: "), row
    assert fault in row["detail"], row
    assert row["custody_ok"] is False
    assert fault in row["custody_detail"]
    assert "not stored safely" in row["honesty"]
    # The key bytes are never echoed.
    assert _FAKE_KEYTAB.hex() not in repr(row)


@pytest.mark.asyncio
async def test_custody_fault_row_never_reports_windows_login_working(kerberos_on):
    """The row's fields agree: an exposed keytab is unhealthy AND not_working, even when the
    last Negotiate probe succeeded (which alone would make windows_login_status "working")."""
    os.chmod(kerberos_on["keytab"], 0o644)
    row = await metrics_api._kerberos_windows_login_health_row()
    assert row["status"] == "unhealthy", row
    assert row["custody_ok"] is False
    assert row["windows_login_status"] == "not_working", row
