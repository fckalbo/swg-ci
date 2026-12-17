"""Windows-login status (GET /admin/identity/kerberos) honours the keytab custody check.

A keytab with the wrong mode or group, or readable by everyone, is a key exposure. The status the
Admin UI shows must then say ``not_working`` and name the fault, even when the last Negotiate
probe succeeded, matching the Health "Windows login (Kerberos)" row. Real keytab file under
tmp_path (written by the upload endpoint); custody is not mocked.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from sidecar.app import admin_keycloak_kerberos as kerb_mod
from sidecar.app import config as config_mod
from sidecar.tests.test_w5_sso_kerberos_custody import _FAKE_KEYTAB, _upload, kerberos_box  # noqa: F401

_STATUS = "/admin/identity/kerberos"
_PROBE = "/admin/identity/kerberos/spnego-probe"


def _working_box(box, monkeypatch: pytest.MonkeyPatch):
    """Keytab uploaded with safe custody, Kerberos configured, Negotiate probe succeeded."""
    client, headers = box["client"], box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    assert _upload(client, headers).status_code == 200
    asyncio.run(
        kerb_mod._store_kerberos_config_meta(
            {
                "configured": True,
                "server_principal": "HTTP/idp.corp.example@CORP.EXAMPLE",
                "kerberos_realm": "CORP.EXAMPLE",
                "keytab_path": "/opt/keycloak/conf/kerberos/idp.keytab",
                "spnego_requirement": "ALTERNATIVE",
            }
        )
    )

    async def _fake_negotiate(*, authorization: str, **_k):
        return {"ok": True, "detail": "spnego_ok"}

    monkeypatch.setattr(kerb_mod, "_run_spnego_probe_against_keycloak", _fake_negotiate)
    good = client.post(_PROBE, headers=headers, json={"negotiate": "dGVzdA=="})
    assert good.status_code == 200, good.text[:400]
    assert good.json()["ok"] is True
    return client, headers


def test_safe_custody_and_probe_ok_is_working(kerberos_box, monkeypatch):
    client, headers = _working_box(kerberos_box, monkeypatch)
    body = client.get(_STATUS, headers=headers).json()
    assert body["custody_ok"] is True, body
    assert body["windows_login_status"] == "working", body
    assert "keytab_custody_fault" not in str(body.get("detail") or "")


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
def test_custody_fault_is_not_working_even_when_probe_worked(
    kerberos_box, monkeypatch, file_mode, dir_mode, gid_shift, fault
):
    client, headers = _working_box(kerberos_box, monkeypatch)
    keytab = kerberos_box["kdir"] / "idp.keytab"
    assert keytab.is_file()
    os.chmod(keytab, file_mode)
    os.chmod(kerberos_box["kdir"], dir_mode)
    if gid_shift:
        # Expected group G differs from the file's group: a wrong-group keytab.
        monkeypatch.setattr(config_mod, "SWG_KERBEROS_GID", os.getgid() + gid_shift)

    body = client.get(_STATUS, headers=headers).json()
    # The probe really did succeed: only custody makes this not working.
    assert body["last_probe"]["ok"] is True
    assert body["custody_ok"] is False, body
    assert body["windows_login_status"] == "not_working", body
    assert body["detail"].startswith("keytab_custody_fault: "), body
    assert fault in body["detail"], body
    assert fault in body["custody_detail"], body

    # A fresh successful Negotiate probe does not turn an exposed keytab back to working.
    again = client.post(_PROBE, headers=headers, json={"negotiate": "dGVzdA=="}).json()
    assert again["ok"] is True
    assert again["windows_login_status"] == "not_working", again
    assert again["custody_ok"] is False
    assert fault in again["custody_detail"]

    # Key bytes are never echoed.
    assert _FAKE_KEYTAB.hex() not in str(body)
