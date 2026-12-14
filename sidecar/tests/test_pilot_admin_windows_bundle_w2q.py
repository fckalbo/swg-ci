"""W2-Q fix round: Admin Windows agent download carries the appliance box key."""

from __future__ import annotations

import zipfile
from io import BytesIO
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import main as app_main
from sidecar.app.licensing.identity import BoxIdentity
from sidecar.app.pilot import software_signing as sw
from sidecar.tests.test_agent_package_appliance_ca import _ca_pem, _package
from sidecar.tests.test_admin_routes_coverage import _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def _zip_files(payload: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(BytesIO(payload)) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


def test_windows_agent_download_includes_box_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pkg = _package(tmp_path)
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "ca.crt").write_bytes(_ca_pem())
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption, PublicFormat

    key = Ed25519PrivateKey.generate()
    box = BoxIdentity(
        deployment_id="dep-0123456789abcdef",
        private_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(),
        public_pem=key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
        created_at=0,
    )
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", AsyncMock(return_value=box))

    _patch_lifespan_deps(monkeypatch)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.get(
            "/admin/endpoints/windows-agent/download",
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200, r.text
    files = _zip_files(r.content)
    assert sw.BUNDLE_BOX_KEY_FILE in files
    assert files[sw.BUNDLE_BOX_KEY_FILE] == box.public_pem.encode()
    assert files["ca.crt"]  # appliance CA injected by build_agent_zip_bytes