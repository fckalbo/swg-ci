"""W2-PF7: swg_admin_ui_cert_days_to_expiry on a fresh box (F-075 class).

Proof attempt 3: the first certificate-manager check ran 7 s before the Admin UI certificate was
issued. The gauge read 0.0 ("expires now") for 30 minutes and AdminUICertificateExpiryCritical /
Warning fired. The rules treat a negative value as "unknown, no alarm" (``>= 0`` guard) and the
sidecar inbox reads ``< 0`` as absent, so:

- missing or unreadable certificate -> -1 (unknown), never 0;
- issuing or importing the certificate refreshes the gauge at once, not 30 minutes later;
- an expired certificate exports 0 (still alarms), never a negative value that reads as unknown.
"""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "scripts" / "runtime"
if str(RUNTIME) not in sys.path:
    sys.path.insert(0, str(RUNTIME))

import cert_rotation_daemon as daemon  # noqa: E402
from certmgmt import admin_ui as admin_ui_mod  # noqa: E402
from certmgmt.admin_ui import certificate_config  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402

MGMT_IP = "192.0.2.10"


def _gauge() -> float:
    return float(daemon.ADMIN_UI_DAYS_TO_EXPIRY._value.get())


def _cfg(tmp_path: Path) -> dict:
    certs = tmp_path / "certs"
    (certs / "admin-ui").mkdir(parents=True)
    ca_cert = certs / "ca.crt"
    ca_key = certs / "ca.key"
    ca_pem, ca_key_pem = generate_ca_pem("Test Pilot CA", key_size=2048)
    ca_cert.write_text(ca_pem, encoding="utf-8")
    ca_key.write_text(ca_key_pem, encoding="utf-8")
    leaf_pem, leaf_key = issue_leaf_pem("proxy.test", ca_cert, ca_key, validity_days=30)
    target_cert = certs / "envoy.crt"
    target_key = certs / "envoy.key"
    target_cert.write_text(leaf_pem, encoding="utf-8")
    target_key.write_text(leaf_key, encoding="utf-8")
    cfg = certificate_config(
        "https",
        MGMT_IP,
        str(certs / "admin-ui" / "admin-ui.crt"),
        str(certs / "admin-ui" / "admin-ui.key"),
        "admin.example.test",
    )
    cfg.update(
        {
            "target_cert": target_cert,
            "target_key": target_key,
            "ca_cert": ca_cert,
            "ca_key": ca_key,
            # Far above 30 days left: _tick must not try an Envoy leaf rotation here.
            "rotate_before_days": 7,
            "check_interval_seconds": 1800,
            "envoy_containers": ["envoy-a"],
            "metrics_port": 0,
            "health_timeout": 1,
            "health_poll": 0.01,
            "force_file": None,
        }
    )
    return cfg


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    monkeypatch.setenv("CERT_EVENTS_FILE", str(tmp_path / "events.json"))
    # No Admin UI listener in a unit test: a promoted certificate is accepted as is.
    monkeypatch.setattr(admin_ui_mod, "_reload_admin_ui_if_present", lambda client, c: (True, "test"))
    daemon.ADMIN_UI_DAYS_TO_EXPIRY.set(12345)  # sentinel: every test must overwrite it
    return _cfg(tmp_path)


def _write_expired_admin_ui_leaf(cfg: dict) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin.example.test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=40))
        .not_valid_after(now - dt.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("admin.example.test")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cfg["admin_ui_cert"].write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def test_missing_admin_ui_certificate_exports_unknown_not_zero(cfg: dict) -> None:
    assert not cfg["admin_ui_cert"].exists()
    daemon._tick(cfg)
    assert _gauge() == -1.0, "a missing Admin UI certificate must read -1 (unknown), never 0"


def test_unreadable_admin_ui_certificate_exports_unknown(cfg: dict) -> None:
    cfg["admin_ui_cert"].write_text("not a certificate\n", encoding="utf-8")
    daemon._tick(cfg)
    assert _gauge() == -1.0


def test_http_mode_exports_unknown(cfg: dict) -> None:
    cfg["admin_ui_scheme"] = "http"
    daemon._tick(cfg)
    assert _gauge() == -1.0


def test_expired_admin_ui_certificate_exports_zero_so_it_still_alarms(cfg: dict) -> None:
    _write_expired_admin_ui_leaf(cfg)
    daemon._tick(cfg)
    assert _gauge() == 0.0, "an expired certificate must read 0 (critical), not a negative 'unknown'"


def test_first_loop_issues_the_certificate_and_refreshes_the_gauge_at_once(
    cfg: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fresh-box order: first check (no certificate), then issue, then sleep 30 min."""

    class _StopLoop(Exception):
        pass

    seen_during_sleep: list[float] = []

    def _sleep(_seconds: float) -> None:
        seen_during_sleep.append(_gauge())
        raise _StopLoop

    monkeypatch.setattr(daemon, "_read_env", lambda: cfg)
    monkeypatch.setattr(daemon, "_serve_http", lambda _cfg: None)
    monkeypatch.setattr(daemon.time, "sleep", _sleep)
    assert not cfg["admin_ui_cert"].exists()

    with pytest.raises(_StopLoop):
        daemon.main()

    assert cfg["admin_ui_cert"].is_file(), "the first loop must issue the Admin UI certificate"
    # Default Admin UI lifetime is 397 days: the value must be there before the 30-minute sleep.
    assert seen_during_sleep and seen_during_sleep[0] > 390, seen_during_sleep


def test_import_refreshes_the_gauge_at_once(cfg: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}

    def _build_handler(**kwargs):
        captured.update(kwargs)
        return object

    class _Server:
        def __init__(self, *_a, **_k) -> None:
            pass

        def serve_forever(self) -> None:
            return None

    monkeypatch.setattr(daemon, "build_handler", _build_handler)
    monkeypatch.setattr(daemon, "CertMgmtHTTPServer", _Server)
    daemon._serve_http(cfg)
    importer = captured["request_admin_ui_import"]
    assert importer is not None

    daemon._tick(cfg)  # no certificate yet
    assert _gauge() == -1.0

    cert_pem, key_pem = issue_leaf_pem(
        "admin.example.test",
        cfg["ca_cert"],
        cfg["ca_key"],
        dns_sans=["admin.example.test"],
        ip_sans=[MGMT_IP],
        validity_days=100,
    )
    importer(cert_pem, key_pem)
    assert 99 < _gauge() <= 100, _gauge()


# --- W2-PF7 round 2: the inspection leaf (swg_cert_days_to_expiry), same contract ---------------


def _leaf_gauge() -> float:
    return float(daemon.DAYS_TO_EXPIRY._value.get())


def _write_expired_leaf(path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "proxy.test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=40))
        .not_valid_after(now - dt.timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def test_inspection_leaf_missing_exports_unknown_not_zero(cfg: dict) -> None:
    daemon.DAYS_TO_EXPIRY.set(12345)
    cfg["target_cert"].unlink()
    daemon._tick(cfg)
    assert _leaf_gauge() == -1.0, "a missing inspection leaf must read -1 (unknown), never 0"


def test_inspection_leaf_unreadable_exports_unknown_not_zero(cfg: dict) -> None:
    daemon.DAYS_TO_EXPIRY.set(12345)
    cfg["target_cert"].write_text("not a certificate\n", encoding="utf-8")
    daemon._tick(cfg)
    assert _leaf_gauge() == -1.0


def test_inspection_leaf_valid_exports_its_days(cfg: dict) -> None:
    daemon.DAYS_TO_EXPIRY.set(12345)
    daemon._tick(cfg)
    assert 29 < _leaf_gauge() <= 30


def test_inspection_leaf_expired_exports_zero_so_it_still_alarms(
    cfg: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    daemon.DAYS_TO_EXPIRY.set(12345)
    _write_expired_leaf(cfg["target_cert"])
    # An expired leaf starts a rotation in _tick; this test is about the exported value only.
    monkeypatch.setattr(daemon, "_run_rotation", lambda c, leaf_opts=None: False)
    daemon._tick(cfg)
    assert _leaf_gauge() == 0.0, "an expired inspection leaf must read 0 (critical), not negative"
