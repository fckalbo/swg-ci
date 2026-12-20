"""W6R-CERT: a failed certificate renewal must raise its own alert (founder ruling 2026-12-20, L3141).

The auto-renewed certificates keep their ~7-day warning only if a failed renewal raises its own
alert. Before this change the only failure signal was the counter swg_cert_rotation_failure_total,
alerted with ``increase(...[5m]) > 0``. The certificate manager checks every 30 minutes, so a
renewal that keeps failing fired about 4 minutes after each check and resolved about 25 minutes
later: the alert flapped and spent most of the time resolved.

Contract of the certificate manager (scripts/runtime/cert_rotation_daemon.py) tested here:

- ``swg_cert_renewal_failing{cert="inspection"|"admin_ui"}`` is set by every check of that
  certificate: 1 after a failed renewal (it stays 1 until a renewal works), 0 after a renewal or
  when none is due, -1 when the check could not read the inspection leaf (unknown: that state is
  InspectionCertificateUnreadable's, W2-PF7, so it is not counted twice);
- a fresh (or restarted) certificate manager exports no sample of it before its first check: it
  never says "not failing" before it has looked;
- Part B: ``swg_device_control_plane_cert_days_to_expiry`` reads certs/sidecar-8443.pem (the data
  :8443 certificate every enrolled Windows PC uses): days left, -1 unknown, 0 expired; -1 (never 0)
  before the first check.
"""

from __future__ import annotations

import datetime as dt
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from prometheus_client import REGISTRY

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "scripts" / "runtime"
if str(RUNTIME) not in sys.path:
    sys.path.insert(0, str(RUNTIME))

import cert_rotation_daemon as daemon  # noqa: E402
from certmgmt import admin_ui as admin_ui_mod  # noqa: E402
from certmgmt.admin_ui import certificate_config  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402

MGMT_IP = "192.0.2.10"
DATA_IP = "198.51.100.79"
FAILING = "swg_cert_renewal_failing"
DEVICE_DAYS = "swg_device_control_plane_cert_days_to_expiry"
DEVICE_LIFETIME = "swg_device_control_plane_cert_lifetime_days"


def _failing(cert: str) -> float | None:
    return REGISTRY.get_sample_value(FAILING, {"cert": cert})


def _device_days() -> float | None:
    return REGISTRY.get_sample_value(DEVICE_DAYS)


def _device_lifetime() -> float | None:
    return REGISTRY.get_sample_value(DEVICE_LIFETIME)


def _force_failing(cert: str, value: float) -> None:
    """Start a test from a known previous value (the metric must exist, or the test fails)."""
    metric = getattr(daemon, "RENEWAL_FAILING", None)
    assert metric is not None, "cert_rotation_daemon has no RENEWAL_FAILING gauge (swg_cert_renewal_failing)"
    metric.labels(cert=cert).set(value)


def _write_leaf(certs: Path, name: str, *, days: int) -> tuple[Path, Path]:
    leaf_pem, leaf_key = issue_leaf_pem("proxy.test", certs / "ca.crt", certs / "ca.key", validity_days=days)
    crt, key = certs / f"{name}.crt", certs / f"{name}.key"
    crt.write_text(leaf_pem, encoding="utf-8")
    key.write_text(leaf_key, encoding="utf-8")
    return crt, key


def _write_8443(certs: Path, *, days: int) -> Path:
    """Same layout as tls-bootstrap.py / ca_lifecycle._issue_sidecar_8443: key first, then chain."""
    chain, key = issue_leaf_pem(
        DATA_IP, certs / "ca.crt", certs / "ca.key",
        dns_sans=["swg-sidecar.local"], ip_sans=[DATA_IP], validity_days=days, organization="AI-SWG",
    )
    pem = certs / "sidecar-8443.pem"
    pem.write_text(key + chain, encoding="utf-8")
    return pem


def _expired_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, DATA_IP)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=400))
        .not_valid_after(now - dt.timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return key_pem + cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def cfg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    monkeypatch.setenv("CERT_EVENTS_FILE", str(tmp_path / "events.json"))
    monkeypatch.setattr(admin_ui_mod, "_reload_admin_ui_if_present", lambda client, c: (True, "test"))
    certs = tmp_path / "certs"
    (certs / "admin-ui").mkdir(parents=True)
    ca_pem, ca_key_pem = generate_ca_pem("Test Pilot CA", key_size=2048)
    (certs / "ca.crt").write_text(ca_pem, encoding="utf-8")
    (certs / "ca.key").write_text(ca_key_pem, encoding="utf-8")
    target_cert, target_key = _write_leaf(certs, "server", days=30)
    _write_8443(certs, days=365)
    c = certificate_config(
        "https", MGMT_IP,
        str(certs / "admin-ui" / "admin-ui.crt"), str(certs / "admin-ui" / "admin-ui.key"),
        "admin.example.test",
    )
    c.update(
        {
            "target_cert": target_cert,
            "target_key": target_key,
            "ca_cert": certs / "ca.crt",
            "ca_key": certs / "ca.key",
            "rotate_before_days": 7,
            "check_interval_seconds": 1800,
            "envoy_containers": ["envoy-a"],
            "metrics_port": 0,
            "health_timeout": 1,
            "health_poll": 0.01,
            "force_file": None,
        }
    )
    return c


def _due(cfg: dict) -> None:
    """Inspection leaf with 5 days left: below ROTATE_BEFORE_DAYS=7, so the check renews it."""
    _write_leaf(cfg["ca_cert"].parent, "server", days=5)


class _StopLoop(Exception):
    pass


def _one_main_loop(cfg: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run exactly one check of main() (the first, as at process start), stop at the sleep."""

    def _sleep(_seconds: float) -> None:
        raise _StopLoop

    monkeypatch.setattr(daemon, "_read_env", lambda: cfg)
    monkeypatch.setattr(daemon, "_serve_http", lambda _cfg: None)
    monkeypatch.setattr(daemon.time, "sleep", _sleep)
    with pytest.raises(_StopLoop):
        daemon.main()


# --- a fresh process --------------------------------------------------------------------------


def test_fresh_process_reports_no_renewal_state_and_no_zero_days_before_its_first_check(
    tmp_path: Path,
) -> None:
    """Import only (the HTTP thread can answer /metrics before the first check has finished)."""
    code = (
        "import sys\n"
        f"sys.path.insert(0, {str(RUNTIME)!r})\n"
        "import cert_rotation_daemon\n"
        "from prometheus_client import REGISTRY, generate_latest\n"
        "print(generate_latest(REGISTRY).decode())\n"
    )
    env = {k: v for k, v in os.environ.items() if k != "PROMETHEUS_MULTIPROC_DIR"}
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=120, cwd=tmp_path, env=env
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    lines = proc.stdout.splitlines()
    assert f"# TYPE {FAILING} gauge" in lines, f"{FAILING} is not exported by the certificate manager"
    samples = [ln for ln in lines if ln.startswith(FAILING)]
    assert samples == [], f"a fresh process must not report a renewal state before its first check: {samples}"
    device = [ln for ln in lines if ln.startswith(DEVICE_DAYS)]
    assert device == [f"{DEVICE_DAYS} -1.0"], (
        f"before the first check the :8443 days must read -1 (unknown), never 0 (expired): {device}"
    )
    lifetime = [ln for ln in lines if ln.startswith(DEVICE_LIFETIME)]
    assert lifetime == [f"{DEVICE_LIFETIME} -1.0"], (
        f"before the first check the :8443 lifetime must read -1 (unknown): {lifetime}"
    )


# --- inspection leaf ----------------------------------------------------------------------------


def test_real_failed_renewal_sets_1(cfg: dict) -> None:
    """A real failure: the CA key cannot sign, so issuing the new leaf raises inside the check."""
    _force_failing("inspection", 0)
    _due(cfg)
    cfg["ca_key"].write_text("not a key\n", encoding="utf-8")
    daemon._tick(cfg)
    assert _failing("inspection") == 1.0


def test_failure_stays_1_across_checks_and_a_success_resets_0(
    cfg: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    _due(cfg)
    _force_failing("inspection", 0)

    def _promote_fails(c, client, leaf_opts=None, *, on_success=None, on_failure=None):
        # leaf_rotator: a failed promote calls on_failure, restores the backup, then raises.
        if on_failure:
            on_failure()
        raise OSError("promote failed")

    monkeypatch.setattr(daemon, "run_leaf_rotation", _promote_fails)
    for _check in range(3):
        daemon._tick(cfg)
        assert _failing("inspection") == 1.0, "a renewal that keeps failing must stay 1 at every check"

    def _promote_ok(c, client, leaf_opts=None, *, on_success=None, on_failure=None):
        if on_success:
            on_success()
        return True

    monkeypatch.setattr(daemon, "run_leaf_rotation", _promote_ok)
    daemon._tick(cfg)
    assert _failing("inspection") == 0.0, "a renewal that works must clear the failure"


def test_a_check_with_no_renewal_due_reports_0(cfg: dict) -> None:
    _force_failing("inspection", 1)
    daemon._tick(cfg)  # 30 days left: nothing to renew
    assert _failing("inspection") == 0.0


def test_unreadable_inspection_leaf_reports_unknown_not_failing_and_not_ok(cfg: dict) -> None:
    """-1: InspectionCertificateUnreadable (35 min, quiet on a fresh box) owns this state."""
    _force_failing("inspection", 0)
    cfg["target_cert"].write_text("not a certificate\n", encoding="utf-8")
    daemon._tick(cfg)
    assert _failing("inspection") == -1.0


def test_unexpected_error_in_the_check_reports_failing(cfg: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """A check that could not finish cannot say "not failing" (fail closed)."""
    _force_failing("inspection", 0)
    cfg["admin_ui_scheme"] = "http"

    def _boom(_cfg: dict) -> None:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(daemon, "_tick", _boom)
    _one_main_loop(cfg, monkeypatch)
    assert _failing("inspection") == 1.0


def test_manual_rotation_from_the_console_updates_the_state(
    cfg: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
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
    rotate = captured["request_leaf_rotate"]

    _force_failing("inspection", 0)

    def _issue_fails(c, client, leaf_opts=None, *, on_success=None, on_failure=None):
        raise ValueError("new leaf did not validate")

    monkeypatch.setattr(daemon, "run_leaf_rotation", _issue_fails)
    with pytest.raises(ValueError):
        rotate(None)
    assert _failing("inspection") == 1.0

    def _ok(c, client, leaf_opts=None, *, on_success=None, on_failure=None):
        if on_success:
            on_success()
        return True

    monkeypatch.setattr(daemon, "run_leaf_rotation", _ok)
    assert rotate(None) is True
    assert _failing("inspection") == 0.0


# --- Admin UI leaf -------------------------------------------------------------------------------


@pytest.mark.parametrize("outcome", ["returns_false", "raises"])
def test_failed_admin_ui_renewal_sets_1(cfg: dict, monkeypatch: pytest.MonkeyPatch, outcome: str) -> None:
    _force_failing("admin_ui", 0)

    def _renew(_cfg, _client):
        if outcome == "raises":
            raise ValueError("issued certificate lacks the SAN entries")
        return False

    monkeypatch.setattr(daemon, "run_admin_ui_leaf_rotation", _renew)
    _one_main_loop(cfg, monkeypatch)
    assert _failing("admin_ui") == 1.0
    assert _failing("inspection") == 0.0, "the inspection leaf (30 days left) is fine: one row per certificate"


def test_admin_ui_success_resets_0(cfg: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    _force_failing("admin_ui", 1)
    # Real path: no Admin UI certificate yet, so the first check issues one.
    _one_main_loop(cfg, monkeypatch)
    assert cfg["admin_ui_cert"].is_file()
    assert _failing("admin_ui") == 0.0


def test_http_mode_has_no_admin_ui_renewal_row(cfg: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    metric = getattr(daemon, "RENEWAL_FAILING", None)
    assert metric is not None, "cert_rotation_daemon has no RENEWAL_FAILING gauge"
    try:
        metric.remove("admin_ui")
    except KeyError:
        pass
    cfg["admin_ui_scheme"] = "http"
    _one_main_loop(cfg, monkeypatch)
    assert _failing("admin_ui") is None, "no Admin UI certificate to renew in HTTP mode: no row"
    assert _failing("inspection") == 0.0


# --- Part B: the data :8443 certificate -----------------------------------------------------------


def test_device_control_plane_days_come_from_sidecar_8443_pem(cfg: dict) -> None:
    daemon._tick(cfg)
    days = _device_days()
    assert days is not None, f"{DEVICE_DAYS} is not exported"
    assert 364 < days <= 365, days


def test_device_control_plane_missing_or_unreadable_is_unknown(cfg: dict) -> None:
    pem = cfg["ca_cert"].parent / "sidecar-8443.pem"
    pem.unlink()
    daemon._tick(cfg)
    assert _device_days() == -1.0, "a missing :8443 certificate must read -1 (unknown), never 0"
    pem.write_text("not a certificate\n", encoding="utf-8")
    daemon._tick(cfg)
    assert _device_days() == -1.0


def test_device_control_plane_expired_reads_0_so_it_still_alarms(cfg: dict) -> None:
    (cfg["ca_cert"].parent / "sidecar-8443.pem").write_bytes(_expired_pem())
    daemon._tick(cfg)
    assert _device_days() == 0.0


def test_device_control_plane_days_refresh_even_when_the_inspection_leaf_is_unreadable(cfg: dict) -> None:
    _write_8443(cfg["ca_cert"].parent, days=100)
    cfg["target_cert"].write_text("not a certificate\n", encoding="utf-8")
    daemon._tick(cfg)
    days = _device_days()
    assert days is not None and 99 < days <= 100, days


# --- round 2 (CTO ruling): the :8443 lifetime, for the 30 % / 10 % bands -------------------------


def _lifetime_of(pem: Path) -> float:
    """notAfter - notBefore of the file, in days, read here independently of the daemon. The
    issuer backdates notBefore by 2 hours (clock skew), so a 365-day leaf is 365.083 days."""
    cert = x509.load_pem_x509_certificate(pem.read_bytes())
    return (cert.not_valid_after_utc - cert.not_valid_before_utc).total_seconds() / 86400


def test_device_control_plane_lifetime_is_not_after_minus_not_before(cfg: dict) -> None:
    daemon._tick(cfg)
    life = _device_lifetime()
    assert life is not None, f"{DEVICE_LIFETIME} is not exported"
    assert life == pytest.approx(_lifetime_of(cfg["ca_cert"].parent / "sidecar-8443.pem"), abs=1e-6)
    assert 365.0 <= life <= 365.1, life


def test_device_control_plane_lifetime_of_a_30_day_lab_copy(cfg: dict) -> None:
    pem = _write_8443(cfg["ca_cert"].parent, days=30)
    daemon._tick(cfg)
    assert _device_lifetime() == pytest.approx(_lifetime_of(pem), abs=1e-6)
    assert 30.0 <= _device_lifetime() <= 30.1


def test_device_control_plane_lifetime_unknown_when_unreadable(cfg: dict) -> None:
    pem = cfg["ca_cert"].parent / "sidecar-8443.pem"
    daemon._tick(cfg)
    assert 365.0 <= _device_lifetime() <= 365.1
    pem.write_text("not a certificate\n", encoding="utf-8")
    daemon._tick(cfg)
    assert _device_lifetime() == -1.0, "an unreadable :8443 certificate has an unknown lifetime (-1)"
    pem.unlink()
    daemon._tick(cfg)
    assert _device_lifetime() == -1.0


def test_device_control_plane_expired_keeps_its_real_lifetime(cfg: dict) -> None:
    (cfg["ca_cert"].parent / "sidecar-8443.pem").write_bytes(_expired_pem())
    daemon._tick(cfg)
    assert _device_days() == 0.0
    assert _device_lifetime() == pytest.approx(398.0, abs=1e-3), "notAfter - notBefore = 400 - 2 days"
