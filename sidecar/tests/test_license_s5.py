"""S5 licence v2: binding, sealed images, keyring, grace, seat wall, vendor round trip.

Uses the real sidecar modules with monkeypatch (an earlier version replaced sys.modules entries for
sidecar.app.config without restoring them, which broke every test that ran after it).
"""

from __future__ import annotations

import base64
import importlib.util
import json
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
from sidecar.app.licensing import identity, seats, store, verify
from sidecar.app.licensing.schema import (
    COMMUNITY_MAX_USERS,
    LicenseContext,
    LicensePayload,
    LicenseStatus,
)

ROOT = Path(__file__).resolve().parents[2]


def _pem_pair() -> tuple[str, str]:
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    public_pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    return private_pem, public_pem


def _payload(**over: object) -> dict:
    now = int(time.time())
    base = {
        "lic_id": "lic-s5-001",
        "deployment_id": "dep-bound-abc",
        "customer_name": "S5 Corp",
        "customer_id": "cus-s5",
        "tenant_id": "global",
        "issued_at": now - 3600,
        "expires_at": now + 86400,
        "max_users": 100,
        "enabled_features": ["category_blocking"],
        "jti": "jti-s5",
    }
    base.update(over)
    return base


@pytest.fixture
def vendor_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    priv, pub = _pem_pair()
    path = tmp_path / "vendor_ed25519.pub"
    path.write_text(pub, encoding="utf-8")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(path))
    monkeypatch.setattr(config_mod, "SWG_LICENSE_KEYRING_DIR", "")
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_DEFAULT_GRACE_DAYS", 30)
    verify._load_vendor_public_key.cache_clear()
    yield priv, path
    verify._load_vendor_public_key.cache_clear()


class _FakeBox:
    deployment_id = "dep-this-box"
    private_pem = ""
    public_pem = ""
    created_at = 0


@pytest.fixture
def this_box(monkeypatch: pytest.MonkeyPatch):
    async def _fake():
        return _FakeBox()

    monkeypatch.setattr(identity, "get_box_identity", _fake)
    return _FakeBox


# --- verify ---------------------------------------------------------------------------------


def test_extra_l1_fields_verify(vendor_key, tmp_path: Path) -> None:
    priv, path = vendor_key
    (tmp_path / "amastan-2026-1.pub").write_text(path.read_text(), encoding="utf-8")
    token = verify.issue_license_token_for_tests(
        _payload(order_ref="PO-1", addons=["dlp"]), private_key_pem=priv, kid="amastan-2026-1"
    )
    payload, status, _ = verify.verify_license_token(token, public_key_path=str(path))
    assert status == LicenseStatus.ACTIVE
    assert (payload.customer_id, payload.order_ref, payload.addons) == ("cus-s5", "PO-1", ["dlp"])


def test_sealed_rejects_lab_kid(vendor_key, monkeypatch: pytest.MonkeyPatch) -> None:
    priv, path = vendor_key
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", True)
    token = verify.issue_license_token_for_tests(_payload(), private_key_pem=priv, kid="lab")
    _, status, msg = verify.verify_license_token(token, public_key_path=str(path))
    assert status == LicenseStatus.INVALID
    assert "sealed" in msg.lower()


def test_default_grace_period(vendor_key) -> None:
    priv, path = vendor_key
    now = int(time.time())
    token = verify.issue_license_token_for_tests(_payload(expires_at=now - 100), private_key_pem=priv)
    _, status, _ = verify.verify_license_token(token, public_key_path=str(path), now=now)
    assert status == LicenseStatus.GRACE
    _, status, _ = verify.verify_license_token(token, public_key_path=str(path), now=now + 31 * 86400)
    assert status == LicenseStatus.EXPIRED


def test_kid_cannot_point_outside_keyring(vendor_key, tmp_path: Path) -> None:
    """The header (kid) is unsigned: a path in kid must not select another key file."""
    priv, path = vendor_key
    attacker_priv, attacker_pub = _pem_pair()
    evil_dir = tmp_path / "elsewhere"
    evil_dir.mkdir()
    (evil_dir / "evil.pub").write_text(attacker_pub, encoding="utf-8")
    for kid in ("elsewhere/evil", "./elsewhere/evil", "../" + tmp_path.name + "/elsewhere/evil"):
        token = verify.issue_license_token_for_tests(
            _payload(max_users=9999), private_key_pem=attacker_priv, kid=kid
        )
        _, status, _ = verify.verify_license_token(token, public_key_path=str(path))
        assert status == LicenseStatus.INVALID, kid


# --- binding --------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_binding_rejects_wrong_box(this_box) -> None:
    problem = await identity.binding_problem("dep-other-box")
    assert problem is not None and "dep-other-box" in problem
    assert await identity.binding_problem("dep-this-box") is None


@pytest.mark.asyncio
async def test_unbound_ok_on_lab(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", False)
    assert await identity.binding_problem("dep-local-dev") is None


@pytest.mark.asyncio
async def test_unbound_refused_when_sealed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_SEALED_IMAGE", True)
    assert await identity.binding_problem("dep-local-dev") is not None


@pytest.mark.asyncio
async def test_resolve_enforces_binding_for_stored_token(vendor_key, this_box, monkeypatch) -> None:
    """A token already in Redis for another box must not count as valid (not only at activation)."""
    priv, _path = vendor_key
    token = verify.issue_license_token_for_tests(_payload(deployment_id="dep-other-box"), private_key_pem=priv)

    async def _token():
        return token

    async def _epoch():
        return 0

    monkeypatch.setattr(store, "_load_token_from_redis", _token)
    monkeypatch.setattr(store, "_current_cache_epoch", _epoch)
    store._invalidate_cache()
    ctx = await store.resolve_license_context(force_refresh=True)
    assert ctx.status == LicenseStatus.INVALID
    assert "dep-other-box" in ctx.message
    store._invalidate_cache()


# --- seat wall ------------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [LicenseStatus.EXPIRED, LicenseStatus.INVALID])
async def test_dead_licence_seat_wall_is_community(status, monkeypatch: pytest.MonkeyPatch) -> None:
    dead = LicenseContext(status=status, payload=LicensePayload.model_validate(_payload(max_users=500)))

    async def _ctx(**_k):
        return dead

    async def _count(**_k):
        return COMMUNITY_MAX_USERS

    monkeypatch.setattr(seats, "resolve_license_context", _ctx)
    monkeypatch.setattr(seats, "count_named_seats", _count)
    with pytest.raises(PermissionError):
        await seats.assert_seat_available()


# --- vendor tool round trip -----------------------------------------------------------------


def _tool():
    spec = importlib.util.spec_from_file_location(
        "amastan_license_s5", ROOT / "tools" / "vendor-licensing" / "amastan_license.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_vendor_request_binding_and_usage_report(vendor_key, tmp_path: Path, capsys) -> None:
    priv, pub_path = vendor_key
    vendor_pem = tmp_path / "vendor.pem"
    vendor_pem.write_text(priv, encoding="utf-8")
    box_priv = Ed25519PrivateKey.generate()
    box_pub = box_priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    request = tmp_path / "activation-request.json"
    request.write_text(json.dumps({"deployment_id": "dep-0123456789abcdef", "box_public_key_pem": box_pub}))
    ledger = tmp_path / "ledger.jsonl"
    tool = _tool()

    rc = tool.main(["mint", "--key", str(vendor_pem), "--ledger", str(ledger), "--customer", "Exemple SARL",
                    "--customer-id", "cus-1", "--pack", "business-100", "--request", str(request)])
    assert rc == 0
    token = capsys.readouterr().out.strip()
    payload, status, _ = verify.verify_license_token(token, public_key_path=str(pub_path))
    assert status == LicenseStatus.ACTIVE and payload.deployment_id == "dep-0123456789abcdef"

    report = {"deployment_id": "dep-0123456789abcdef", "reported_at": int(time.time()), "lic_id": payload.lic_id,
              "status": "active", "utilization": {"named_seats": {"active": 120, "max": 100}}}
    body = json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    signed = {"report": report, "signature_b64": base64.urlsafe_b64encode(box_priv.sign(body)).decode().rstrip("=")}
    good = tmp_path / "usage.json"
    good.write_text(json.dumps(signed))
    assert tool.main(["verify-usage", "--ledger", str(ledger), "--report", str(good)]) == 0
    assert "OVER-USE: 20" in capsys.readouterr().out

    # Report signed by another key (e.g. a copied box) is refused, whatever key it carries.
    other = Ed25519PrivateKey.generate()
    forged = dict(signed, signature_b64=base64.urlsafe_b64encode(other.sign(body)).decode().rstrip("="))
    bad = tmp_path / "forged.json"
    bad.write_text(json.dumps(forged))
    assert tool.main(["verify-usage", "--ledger", str(ledger), "--report", str(bad)]) == 1
