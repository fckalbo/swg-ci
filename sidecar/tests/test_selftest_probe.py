"""Phase E: in-app self-test checks (sidecar/app/selftest/probe.py)."""

from __future__ import annotations

import asyncio
import datetime as dt
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from sidecar.app import config as config_mod
from sidecar.app import database
from sidecar.app.licensing import clock_guard
from sidecar.app.licensing import store as lic_store
from sidecar.app.licensing.schema import LicenseStatus
from sidecar.app.mail import client as mail_client
from sidecar.app.selftest import probe


@pytest.fixture(autouse=True)
def _mute_operator_error_logs(monkeypatch, request):
    if request.node.name == "test_probe_operator_logs_go_to_stderr_only":
        return
    monkeypatch.setattr(
        "sidecar.app.error_codes.logging.log_operator_error",
        lambda *a, **k: None,
    )


# ---------- licence ----------
def _ctx(status, pack="business", seats=50, message=""):
    payload = SimpleNamespace(pack_type=pack, max_users=seats) if status != LicenseStatus.MISSING else None
    return SimpleNamespace(status=status, payload=payload, message=message)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status,expected,ams",
    [
        (LicenseStatus.ACTIVE, "pass", None),
        (LicenseStatus.GRACE, "warn", "AMS-6002"),
        (LicenseStatus.MISSING, "warn", "AMS-6003"),
        (LicenseStatus.EXPIRED, "fail", "AMS-6001"),
        (LicenseStatus.INVALID, "fail", "AMS-6005"),
    ],
)
async def test_licence_status_mapping(monkeypatch, status, expected, ams):
    monkeypatch.setattr(lic_store, "resolve_license_context", AsyncMock(return_value=_ctx(status)))
    monkeypatch.setattr(clock_guard, "clock_state", AsyncMock(return_value={"rolled_back": False}))
    r = await probe.check_licence()
    assert r["status"] == expected
    if ams:
        assert r.get("ams_code") == ams
    else:
        assert "ams_code" not in r


@pytest.mark.asyncio
async def test_licence_expired_uses_6001_not_6005(monkeypatch):
    monkeypatch.setattr(lic_store, "resolve_license_context", AsyncMock(return_value=_ctx(LicenseStatus.EXPIRED)))
    monkeypatch.setattr(clock_guard, "clock_state", AsyncMock(return_value={"rolled_back": False}))
    assert (await probe.check_licence())["ams_code"] == "AMS-6001"


@pytest.mark.asyncio
async def test_licence_invalid_uses_6005(monkeypatch):
    monkeypatch.setattr(lic_store, "resolve_license_context", AsyncMock(return_value=_ctx(LicenseStatus.INVALID)))
    monkeypatch.setattr(clock_guard, "clock_state", AsyncMock(return_value={"rolled_back": False}))
    assert (await probe.check_licence())["ams_code"] == "AMS-6005"


@pytest.mark.asyncio
async def test_licence_clock_behind_warns_and_does_not_fail_a_valid_licence(monkeypatch):
    """W6F LABA-12: a clock behind the licence clock (time sync corrected a clock that ran ahead, or it
    was set back) does not invalidate the licence any more, so ST-09 "Licence valid" must not FAIL."""
    monkeypatch.setattr(lic_store, "resolve_license_context", AsyncMock(return_value=_ctx(LicenseStatus.ACTIVE)))
    monkeypatch.setattr(
        clock_guard,
        "clock_state",
        AsyncMock(return_value={"rolled_back": True, "behind_seconds": 1200, "skew_seconds": 300}),
    )
    r = await probe.check_licence()
    assert r["status"] == "warn" and "clock" in r["detail"]
    assert "20 min" in r["detail"]
    assert r["ams_code"] == "AMS-6004"


@pytest.mark.asyncio
async def test_licence_clock_behind_does_not_hide_an_expired_licence(monkeypatch):
    monkeypatch.setattr(lic_store, "resolve_license_context", AsyncMock(return_value=_ctx(LicenseStatus.EXPIRED)))
    monkeypatch.setattr(
        clock_guard,
        "clock_state",
        AsyncMock(return_value={"rolled_back": True, "behind_seconds": 1200, "skew_seconds": 300}),
    )
    r = await probe.check_licence()
    assert r["status"] == "fail" and r["ams_code"] == "AMS-6001"


# ---------- certificates ----------
def _write_cert(path: Path, days: float, *, lifetime: float | None = None) -> None:
    """Write a PEM cert with ``days`` left; optional ``lifetime`` ages not_before."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = dt.datetime.now(dt.timezone.utc)
    not_after = now + dt.timedelta(days=days)
    life = float(lifetime) if lifetime is not None else float(days) + 1.0
    not_before = not_after - dt.timedelta(days=life)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "days,expected,ams",
    [
        # F-148 / CTO r3: leaf warn is renewal-overdue (~7d), not a fixed 21d.
        # 10d left was warn under CERT_WARN_DAYS=21; under cert_bands it is pass.
        (400, "pass", None),
        (10, "pass", None),
        (5, "warn", "AMS-2001"),
        (1, "fail", "AMS-2002"),
    ],
)
async def test_certificate_expiry(monkeypatch, tmp_path, days, expected, ams):
    _write_cert(tmp_path / "ca.crt", 3650, lifetime=3650)
    _write_cert(tmp_path / "server.crt", days)
    monkeypatch.setenv("SWG_CERTS_DIR", str(tmp_path))
    r = await probe.check_certificates()
    assert r["status"] == expected
    if ams:
        assert r.get("ams_code") == ams
    else:
        assert "ams_code" not in r


@pytest.mark.asyncio
async def test_certificate_ca_warns_at_30_percent_lifetime(monkeypatch, tmp_path):
    """CTO r3: CA warn uses 30% of CA lifetime (cert_bands), independent of leaf."""
    # CA ~3650d life, 200d left → below 30% (~1095) → warn; leaf healthy.
    _write_cert(tmp_path / "ca.crt", 200, lifetime=3650)
    _write_cert(tmp_path / "server.crt", 400)
    monkeypatch.setenv("SWG_CERTS_DIR", str(tmp_path))
    r = await probe.check_certificates()
    assert r["status"] == "warn"
    assert r.get("ams_code") == "AMS-2001"


@pytest.mark.asyncio
async def test_certificate_missing_is_skip_not_pass(monkeypatch, tmp_path):
    monkeypatch.setenv("SWG_CERTS_DIR", str(tmp_path))
    assert (await probe.check_certificates())["status"] == "skip"


@pytest.mark.asyncio
async def test_certificate_unreadable_fails_with_2003_not_skip(monkeypatch, tmp_path):
    """Behaviour change: unreadable PEM files FAIL with AMS-2003 (was SKIP when no readable certs)."""
    (tmp_path / "ca.crt").write_text("not-pem", encoding="utf-8")
    (tmp_path / "server.crt").write_text("not-pem", encoding="utf-8")
    monkeypatch.setenv("SWG_CERTS_DIR", str(tmp_path))
    r = await probe.check_certificates()
    assert r["status"] == "fail"
    assert r["ams_code"] == "AMS-2003"


# ---------- alert delivery (the reboot bug) ----------
AM_WITH_RECEIVER = "route: {receiver: hook}\nreceivers:\n- name: hook\n  webhook_configs:\n  - url: http://sink:9098/alerts\n"
AM_EMPTY = "route: {receiver: none}\nreceivers:\n- name: none\n"


def _transport(mail_up: bool, am_original: str | None):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "mail-engine":
            return httpx.Response(200 if mail_up else 503, json={})
        if req.url.path == "/api/v2/status":
            if am_original is None:
                return httpx.Response(503)
            return httpx.Response(200, json={"config": {"original": am_original}})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


@pytest.fixture
def mock_http(monkeypatch):
    def install(mail_up, am_original):
        real = httpx.AsyncClient

        def factory(*a, **k):
            k["transport"] = _transport(mail_up, am_original)
            return real(*a, **k)

        monkeypatch.setattr(probe.httpx, "AsyncClient", factory)

    return install


@pytest.mark.asyncio
async def test_reboot_bug_mail_engine_up_but_sidecar_not_connected_fails(monkeypatch, mock_http):
    mock_http(mail_up=True, am_original=AM_WITH_RECEIVER)
    monkeypatch.setattr(mail_client, "enabled", lambda: False)
    r = await probe.check_alert_delivery()
    assert r["status"] == "fail" and "MAIL_ENGINE_URL" in r["detail"]
    assert r["ams_code"] == "AMS-5001"


@pytest.mark.asyncio
async def test_alertmanager_without_receiver_passes_admin_ui_is_the_path(monkeypatch, mock_http):
    """Plan D8: the Admin UI Notifications inbox pulls firing alerts from
    Alertmanager; an external receiver is optional (rc13 failed ST-14 on this)."""
    mock_http(mail_up=True, am_original=AM_EMPTY)
    monkeypatch.setattr(mail_client, "enabled", lambda: True)
    r = await probe.check_alert_delivery()
    assert r["status"] == "pass"
    assert "Admin UI" in r["detail"] and "no external receiver" in r["detail"]


@pytest.mark.asyncio
async def test_lite_without_mail_engine_is_not_a_warning(monkeypatch, mock_http):
    mock_http(mail_up=False, am_original=AM_EMPTY)
    monkeypatch.setattr(mail_client, "enabled", lambda: False)
    monkeypatch.setattr(probe, "_mail_module_on", lambda: False)
    assert (await probe.check_alert_delivery())["status"] == "pass"


@pytest.mark.asyncio
async def test_alert_mail_engine_down_warns_5002(monkeypatch, mock_http):
    mock_http(mail_up=False, am_original=AM_WITH_RECEIVER)
    monkeypatch.setattr(mail_client, "enabled", lambda: True)
    monkeypatch.setattr(probe, "_mail_module_on", lambda: True)
    r = await probe.check_alert_delivery()
    assert r["status"] == "warn"
    assert "mail engine not running" in r["detail"]
    assert r["ams_code"] == "AMS-5002"


@pytest.mark.asyncio
async def test_alert_delivery_all_good(monkeypatch, mock_http):
    mock_http(mail_up=True, am_original=AM_WITH_RECEIVER)
    monkeypatch.setattr(mail_client, "enabled", lambda: True)
    assert (await probe.check_alert_delivery())["status"] == "pass"


# ---------- secrets ----------
@pytest.mark.asyncio
async def test_secrets_flags_dev_password_and_signing_key(monkeypatch, tmp_path):
    (tmp_path / "vendor_ed25519.pub").write_text("pub")
    (tmp_path / "vendor_ed25519.pem").write_text("PRIVATE")
    monkeypatch.setenv("ADMIN_DEV_PASSWORD", "x")
    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(tmp_path / "vendor_ed25519.pub"))
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", "/config/jwt/public.pem")
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    r = await probe.check_secrets()
    assert r["status"] == "fail"
    assert "ADMIN_DEV_PASSWORD" in r["detail"] and "SIGNING key" in r["detail"]
    assert "PRIVATE" not in r["detail"]
    assert r["ams_code"] == "AMS-7003"


@pytest.mark.asyncio
async def test_secrets_clean(monkeypatch, tmp_path):
    monkeypatch.delenv("ADMIN_DEV_PASSWORD", raising=False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_PUBLIC_KEY_PATH", str(tmp_path / "vendor_ed25519.pub"))
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", "/config/jwt/public.pem")
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    assert (await probe.check_secrets())["status"] == "pass"


# ---------- runner ----------
@pytest.mark.asyncio
async def test_crashing_check_is_reported_as_fail_not_raised(monkeypatch):
    async def boom():
        raise RuntimeError("kaboom")

    reg = probe.RegisteredCheck("ST-07", "Database and cache reachable", boom)
    monkeypatch.setattr(probe, "CHECKS", [reg])
    out = await probe.run_all()
    assert out[0]["id"] == "ST-07"
    assert out[0]["title"] == "Database and cache reachable"
    assert out[0]["status"] == "fail" and "kaboom" in out[0]["detail"]
    assert out[0]["ams_code"] == "AMS-7001"


@pytest.mark.asyncio
async def test_timed_out_check_keeps_declared_id(monkeypatch):
    async def slow():
        await asyncio.sleep(60)

    reg = probe.RegisteredCheck("ST-06", "AI service ready", slow)
    monkeypatch.setattr(probe, "CHECKS", [reg])
    monkeypatch.setattr(probe, "CHECK_TIMEOUT_S", 0.05)
    out = await probe.run_all()
    assert out[0]["id"] == "ST-06"
    assert out[0]["title"] == "AI service ready"
    assert out[0]["status"] == "fail"
    assert out[0]["detail"] == "check timed out"
    assert out[0]["fix"] == "amastan status · docker compose restart sidecar-a"
    assert out[0]["ams_code"] == "AMS-7001"


@pytest.mark.asyncio
async def test_ai_title_matches_proven_ready_state(monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setenv("TRITON_URL", "http://triton:8000")

    class Ctx:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def get(self, url):
            assert url.endswith("/v2/health/ready")
            return httpx.Response(200)

    monkeypatch.setattr(probe.httpx, "AsyncClient", lambda *_a, **_k: Ctx())
    r = await probe.check_ai()
    assert r["title"] == "AI service ready"
    assert r["status"] == "pass"
    assert r["detail"] == "AI service ready"


@pytest.mark.asyncio
async def test_ai_skipped_when_disabled(monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    assert (await probe.check_ai())["status"] == "skip"


@pytest.mark.asyncio
async def test_stores_fail_when_redis_down(monkeypatch):
    monkeypatch.setattr(database, "redis_client", SimpleNamespace(ping=AsyncMock(side_effect=ConnectionError())))
    hello = AsyncMock(return_value={"setName": "rs0", "isWritablePrimary": True})
    monkeypatch.setattr(database, "mongo_client", SimpleNamespace(admin=SimpleNamespace(command=hello)))
    r = await probe.check_stores()
    assert r["status"] == "fail" and "Redis" in r["detail"]
    assert r["ams_code"] == "AMS-7002"
    assert "docker compose restart sidecar-a" in r["fix"]


def test_probe_operator_logs_go_to_stderr_only(monkeypatch):
    import io

    from sidecar.app.error_codes.logging import log_operator_error as real_log

    buf = io.StringIO()
    monkeypatch.setattr(probe.sys, "stderr", buf)
    monkeypatch.setattr("sidecar.app.error_codes.logging.log_operator_error", real_log)
    probe._probe_operator_logger = None
    probe.result("ST-09", "Licence valid", probe.FAIL, "detail", "fix", ams_code="AMS-6001")
    err = buf.getvalue()
    assert "operator_error" in err
    assert "AMS-6001" in err


# ---------- licence per edition (plan WP1) ----------
@pytest.mark.asyncio
async def test_licence_missing_is_correct_on_lite(monkeypatch):
    monkeypatch.setenv("SWG_PACK", "lite")
    monkeypatch.setattr(lic_store, "resolve_license_context", AsyncMock(return_value=_ctx(LicenseStatus.MISSING)))
    monkeypatch.setattr(clock_guard, "clock_state", AsyncMock(return_value={"rolled_back": False}))
    r = await probe.check_licence()
    assert r["status"] == "pass"
    assert "Lite" in r["detail"]


@pytest.mark.asyncio
async def test_licence_missing_fails_on_community(monkeypatch):
    monkeypatch.setenv("SWG_PACK", "community")
    monkeypatch.setattr(lic_store, "resolve_license_context", AsyncMock(return_value=_ctx(LicenseStatus.MISSING)))
    monkeypatch.setattr(clock_guard, "clock_state", AsyncMock(return_value={"rolled_back": False}))
    r = await probe.check_licence()
    assert r["status"] == "fail"
    assert "Community" in r["detail"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "pack,expected",
    [("community_standard", "pass"), ("community-standard", "pass"), ("community_lite", "fail"), ("business", "pass")],
)
async def test_community_licence_must_match_pack(monkeypatch, pack, expected):
    monkeypatch.setenv("SWG_PACK", "community")
    monkeypatch.setattr(
        lic_store, "resolve_license_context", AsyncMock(return_value=_ctx(LicenseStatus.ACTIVE, pack=pack, seats=25))
    )
    monkeypatch.setattr(clock_guard, "clock_state", AsyncMock(return_value={"rolled_back": False}))
    assert (await probe.check_licence())["status"] == expected


@pytest.mark.asyncio
async def test_ai_down_is_a_warning_not_a_failure(monkeypatch):
    """Plan WP3: rules keep working while the AI is down, so self-test warns."""
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setenv("TRITON_URL", "http://triton:8000")

    class Ctx:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def get(self, url):
            raise httpx.ConnectError("refused")

    monkeypatch.setattr(probe.httpx, "AsyncClient", lambda *_a, **_k: Ctx())
    r = await probe.check_ai()
    assert r["status"] == "warn"
    assert "rules still apply" in r["detail"]
