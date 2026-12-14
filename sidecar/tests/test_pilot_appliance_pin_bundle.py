"""W2-Q (F-002): the enrol answer names the appliance, and the Windows bundle can carry its key.

The agent pins the box key from ``box-public-key.pem`` in its install bundle and aborts enrolment
when the enrol answer's fingerprints differ. Keys are generated here; nothing is a real key.
"""

from __future__ import annotations

import zipfile
from io import BytesIO
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sidecar.app.pilot import agent_package
from sidecar.app.pilot import routes as pilot_routes
from sidecar.app.pilot import software_signing as sw
from sidecar.tests.test_agent_package_appliance_ca import _ca_pem, _package


def _box_pem() -> bytes:
    return Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def _bundle_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    pkg = _package(tmp_path)
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "ca.crt").write_bytes(_ca_pem())
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    return pkg


def _zip_files(payload: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(BytesIO(payload)) as zf:
        names = zf.namelist()
        assert len(names) == len(set(names))
        return {name: zf.read(name) for name in names}


def test_bundle_file_name_is_the_one_the_agent_reads() -> None:
    # pilot-connector/internal/pin/pin.go: BundleBoxKeyFile
    assert agent_package.BOX_KEY_FILE == sw.BUNDLE_BOX_KEY_FILE == "box-public-key.pem"


def test_bundle_carries_the_box_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _bundle_env(monkeypatch, tmp_path)
    key = _box_pem()
    payload, _ = agent_package.build_agent_zip_bytes(box_public_pem=key)
    assert _zip_files(payload)["box-public-key.pem"] == key


def test_bundle_box_key_is_never_the_packaged_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pkg = _bundle_env(monkeypatch, tmp_path)
    (pkg / "box-public-key.pem").write_bytes(_box_pem())  # left by a packager, or planted
    key = _box_pem()
    payload, _ = agent_package.build_agent_zip_bytes(box_public_pem=key)
    assert _zip_files(payload)["box-public-key.pem"] == key


def test_bundle_refuses_a_key_that_is_not_ed25519(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _bundle_env(monkeypatch, tmp_path)
    ec_pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )
    for bad in (ec_pem, b"not a key"):
        with pytest.raises(ValueError, match="appliance key"):
            agent_package.build_agent_zip_bytes(box_public_pem=bad)


@pytest.mark.asyncio
async def test_box_public_key_pem_is_the_box_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.licensing.identity import BoxIdentity

    key = _box_pem()
    box = BoxIdentity(deployment_id="dep-0123456789abcdef", private_pem="", public_pem=key.decode(), created_at=0)
    monkeypatch.setattr("sidecar.app.licensing.identity.get_box_identity", AsyncMock(return_value=box))
    assert await sw.box_public_key_pem() == key


@pytest.mark.asyncio
async def test_box_public_key_pem_refuses_without_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sidecar.app.licensing.identity.get_box_identity", AsyncMock(side_effect=RuntimeError("Mongo unavailable"))
    )
    with pytest.raises(RuntimeError, match="appliance key is unavailable"):
        await sw.box_public_key_pem()


@pytest.mark.asyncio
async def test_enrol_answer_carries_the_fingerprints(monkeypatch: pytest.MonkeyPatch) -> None:
    pin = {"ca_sha256": "aa" * 32, "box_key_sha256": "bb" * 32}
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "enforce_enroll_rate_limit", AsyncMock())
    # W2-G: the code is checked before the trail entry, and the enrolment is a guarded change.
    monkeypatch.setattr(pilot_routes.store, "assert_enrollment_code_usable", AsyncMock())
    from sidecar.app import database as database_mod
    from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta

    monkeypatch.setattr(database_mod, "admin_audit_collection", MemColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", MemMeta())
    monkeypatch.setattr(
        pilot_routes.store, "enroll_device", AsyncMock(return_value={"device_id": "dev-1", "token_gen": 0})
    )
    monkeypatch.setattr(pilot_routes, "issue_pilot_device_token", lambda **_kw: "aaa.bbb.ccc")
    monkeypatch.setattr(pilot_routes, "client_ip_for_rate_limit", lambda _request: "192.0.2.10")
    monkeypatch.setattr(sw, "appliance_pin", AsyncMock(return_value=pin))
    body = pilot_routes.EnrollBody(code="code-12345678", hostname="PC-1", os="windows")
    out = await pilot_routes.pilot_enroll(request=None, body=body)
    assert out["appliance_pin"] == pin
    assert out["device_id"] == "dev-1" and out["device_token"] == "aaa.bbb.ccc"
