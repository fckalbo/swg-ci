"""Vendor mint tool (tools/vendor-licensing) produces tokens the appliance verifier accepts (plan F4)."""

import base64
import importlib.util
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sidecar.app.licensing.schema import LicenseStatus
from sidecar.app.licensing.verify import verify_license_token

_TOOL = Path(__file__).resolve().parents[2] / "tools" / "vendor-licensing" / "amastan_license.py"


def _tool():
    spec = importlib.util.spec_from_file_location("amastan_license", _TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _keypair(tmp_path: Path) -> tuple[Path, Path]:
    key = Ed25519PrivateKey.generate()
    pem = tmp_path / "vendor.pem"
    pub = tmp_path / "vendor.pub"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    return pem, pub


def _mint(tool, tmp_path, pem, capsys, *extra) -> str:
    ledger = tmp_path / "ledger.jsonl"
    rc = tool.main(["mint", "--key", str(pem), "--ledger", str(ledger), "--customer", "Exemple SARL",
                    "--customer-id", "cus-0001", "--pack", "business-100", *extra])
    assert rc == 0
    return capsys.readouterr().out.strip()


def test_minted_token_verifies_on_appliance(tmp_path, capsys) -> None:
    tool = _tool()
    pem, pub = _keypair(tmp_path)
    token = _mint(tool, tmp_path, pem, capsys, "--dlp", "--order-ref", "PO-1")
    payload, status, _msg = verify_license_token(token, public_key_path=str(pub))
    assert status == LicenseStatus.ACTIVE
    assert payload.max_users == 100
    assert "dlp_scanning" in payload.enabled_features
    ledger = [json.loads(x) for x in (tmp_path / "ledger.jsonl").read_text().splitlines()]
    assert ledger[0]["payload"]["order_ref"] == "PO-1"


def test_tampered_seats_rejected(tmp_path, capsys) -> None:
    tool = _tool()
    pem, pub = _keypair(tmp_path)
    token = _mint(tool, tmp_path, pem, capsys)
    prefix, hdr, pay, sig = token.split(".")
    body = json.loads(base64.urlsafe_b64decode(pay + "=" * (-len(pay) % 4)))
    body["max_users"] = 500
    forged = ".".join([prefix, hdr, base64.urlsafe_b64encode(json.dumps(body).encode()).decode().rstrip("="), sig])
    _payload, status, _msg = verify_license_token(forged, public_key_path=str(pub))
    assert status != LicenseStatus.ACTIVE


def test_lab_kid_refused(tmp_path, capsys) -> None:
    tool = _tool()
    pem, _pub = _keypair(tmp_path)
    rc = tool.main(["mint", "--key", str(pem), "--ledger", str(tmp_path / "l.jsonl"), "--customer", "x",
                    "--customer-id", "c", "--pack", "business-50", "--kid", "lab"])
    assert rc == 2
    assert not (tmp_path / "l.jsonl").exists()


def test_report_lists_licences(tmp_path, capsys) -> None:
    tool = _tool()
    pem, _pub = _keypair(tmp_path)
    _mint(tool, tmp_path, pem, capsys)
    out = tmp_path / "r.html"
    assert tool.main(["report", "--ledger", str(tmp_path / "ledger.jsonl"), "--out", str(out)]) == 0
    text = out.read_text()
    assert "Exemple SARL" in text and "business" in text
