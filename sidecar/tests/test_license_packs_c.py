"""Phase C (c-packs): vendor packs, Community Standard (O1), grace → Lite modules."""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from sidecar.app import config as config_mod
from sidecar.app.licensing import identity, verify
from sidecar.app.licensing.entitlements import (
    COMMUNITY_LITE_FEATURES,
    COMMUNITY_STANDARD_FEATURES,
    effective_enabled_features,
    effective_max_users,
)
from sidecar.app.licensing.schema import LicenseContext, LicensePayload, LicenseStatus
from sidecar.app.modules.effective import module_states

ROOT = Path(__file__).resolve().parents[2]
TOOL_PATH = ROOT / "tools" / "vendor-licensing" / "amastan_license.py"


def _pem_pair() -> tuple[str, str]:
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    public_pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    return private_pem, public_pem


def _vendor_tool():
    spec = importlib.util.spec_from_file_location("amastan_license_c", TOOL_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def vendor_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    priv, pub = _pem_pair()
    path = tmp_path / "vendor_ed25519.pub"
    path.write_text(pub, encoding="utf-8")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(path))
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEYRING_DIR", "")
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", False)
    verify._load_vendor_public_key.cache_clear()
    yield priv, path
    verify._load_vendor_public_key.cache_clear()


@pytest.mark.parametrize(
    "pack",
    [
        "community-lite",
        "community-standard",
        "business-50",
        "business-100",
        "company-300",
        "company-500",
        "company-1000",
    ],
)
def test_vendor_mints_every_pack(pack: str, vendor_key, tmp_path: Path, capsys) -> None:
    priv, pub_path = vendor_key
    tool = _vendor_tool()
    pem = tmp_path / "vendor.pem"
    pem.write_text(priv, encoding="utf-8")
    ledger = tmp_path / "ledger.jsonl"
    rc = tool.main(
        [
            "mint",
            "--key",
            str(pem),
            "--ledger",
            str(ledger),
            "--customer",
            "Pack Test",
            "--customer-id",
            "cus-pack",
            "--pack",
            pack,
        ]
    )
    assert rc == 0
    token = capsys.readouterr().out.strip()
    payload, status, msg = verify.verify_license_token(token, public_key_path=str(pub_path))
    assert status == LicenseStatus.ACTIVE, msg
    assert payload.max_users >= 25


def test_community_standard_rejects_over_25_seats(vendor_key, tmp_path: Path, capsys) -> None:
    priv, pub_path = vendor_key
    tool = _vendor_tool()
    pem = tmp_path / "vendor.pem"
    pem.write_text(priv, encoding="utf-8")
    ledger = tmp_path / "ledger.jsonl"
    rc = tool.main(
        [
            "mint",
            "--key",
            str(pem),
            "--ledger",
            str(ledger),
            "--customer",
            "X",
            "--customer-id",
            "cus-x",
            "--pack",
            "community-standard",
            "--seats",
            "26",
        ]
    )
    assert rc != 0
    token_attempt = capsys.readouterr().out.strip()
    assert not token_attempt.startswith("SWG-LIC-v2")


def test_community_standard_token_verifier_caps_seats(vendor_key, tmp_path: Path, capsys) -> None:
    """Tampered payload above 25 seats must not verify for community_standard."""
    priv, pub_path = vendor_key
    now = int(time.time())
    token = verify.issue_license_token_for_tests(
        {
            "lic_id": "lic-cs-bad",
            "deployment_id": "default",
            "issued_at": now - 10,
            "expires_at": now + 86400,
            "max_users": 99,
            "max_endpoints": 99,
            "pack_type": "community_standard",
            "enabled_features": sorted(COMMUNITY_STANDARD_FEATURES),
            "jti": "jti-cs-bad",
        },
        private_key_pem=priv,
    )
    _, status, msg = verify.verify_license_token(token, public_key_path=str(pub_path))
    assert status == LicenseStatus.INVALID
    assert "25" in msg


def test_community_standard_enables_licensed_modules(vendor_key, tmp_path: Path, capsys, monkeypatch) -> None:
    priv, pub_path = vendor_key
    tool = _vendor_tool()
    pem = tmp_path / "vendor.pem"
    pem.write_text(priv, encoding="utf-8")
    ledger = tmp_path / "ledger.jsonl"
    assert (
        tool.main(
            [
                "mint",
                "--key",
                str(pem),
                "--ledger",
                str(ledger),
                "--customer",
                "Std",
                "--customer-id",
                "cus-std",
                "--pack",
                "community-standard",
            ]
        )
        == 0
    )
    token = capsys.readouterr().out.strip()
    payload, status, _ = verify.verify_license_token(token, public_key_path=str(pub_path))
    assert status == LicenseStatus.ACTIVE
    ctx = LicenseContext(status=status, payload=payload)
    feats = effective_enabled_features(ctx)
    assert COMMUNITY_STANDARD_FEATURES.issubset(feats)
    monkeypatch.setenv("SWG_LAYOUT", "standard")
    states = module_states(enabled_features=feats)
    assert states["dlp"]["state"] == "on"
    assert states["casb"]["state"] == "on"


def test_expired_paid_falls_back_to_lite_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-exp",
        deployment_id="dep-x",
        issued_at=now - 86400 * 400,
        expires_at=now - 86400 * 60,
        grace_until=now - 86400 * 31,
        max_users=100,
        pack_type="business",
        enabled_features=["category_blocking", "email_filtering", "dlp_scanning"],
        jti="jti-exp",
    )
    ctx = LicenseContext(status=LicenseStatus.EXPIRED, payload=payload, message="expired")
    feats = effective_enabled_features(ctx)
    assert feats == set(COMMUNITY_LITE_FEATURES)
    assert effective_max_users(ctx) == 25
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    states = module_states(enabled_features=feats)
    assert states["dlp"]["state"] == "not_licensed"


@pytest.mark.asyncio
async def test_community_standard_unbound_on_sealed_image(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", True)
    problem = await identity.binding_problem("default", pack_type="community_standard")
    assert problem is None
    problem_paid = await identity.binding_problem("default", pack_type="business")
    assert problem_paid is not None


def test_no_token_is_community_lite_entitlements() -> None:
    ctx = LicenseContext(status=LicenseStatus.MISSING, message="none")
    assert effective_max_users(ctx) == 25
    assert effective_enabled_features(ctx) == set(COMMUNITY_LITE_FEATURES)
