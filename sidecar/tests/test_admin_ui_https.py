from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.admin_ui import certificate_config, run_admin_ui_leaf_rotation  # noqa: E402
from certmgmt.crypto import generate_ca_pem  # noqa: E402
from scripts.identity.keycloak_configure_ai_swg import admin_ui_client_urls  # noqa: E402
from sidecar.app.notifications.query import _operator_links  # noqa: E402


class _NoAdminContainer:
    def get(self, _name: str):
        raise RuntimeError("not found")

    def list(self, **_kwargs):
        return []


class _NoDockerClient:
    containers = _NoAdminContainer()


def _render_nginx(
    tmp_path: Path,
    *,
    scheme: str,
    management_ip: str = "192.0.2.10",
    with_certificate: bool = True,
    http_hatch: bool = False,
) -> subprocess.CompletedProcess[str]:
    template_dir = tmp_path / "templates"
    conf_dir = tmp_path / "conf"
    cert_dir = tmp_path / "certs"
    html_dir = tmp_path / "html"
    stub_bin = tmp_path / "bin"
    for path in (template_dir, conf_dir, cert_dir, html_dir, stub_bin):
        path.mkdir()
    shutil.copyfile(ROOT / "admin-ui" / "nginx.prod.conf", template_dir / "nginx.http.conf")
    shutil.copyfile(
        ROOT / "admin-ui" / "nginx.https.conf.template",
        template_dir / "nginx.https.conf.template",
    )
    shutil.copyfile(
        ROOT / "admin-ui" / "nginx.https.security-headers.inc",
        template_dir / "nginx.https.security-headers.inc",
    )
    shutil.copyfile(
        ROOT / "admin-ui" / "nginx.https.security-csp-default.inc",
        template_dir / "nginx.https.security-csp-default.inc",
    )
    (stub_bin / "nginx").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (stub_bin / "nginx").chmod(0o755)
    (stub_bin / "envsubst").write_text(
        "#!/bin/sh\n"
        "sed -e 's/${ADMIN_UI_PUBLIC_HOST}/'\"$ADMIN_UI_PUBLIC_HOST\"'/g' "
        "-e 's/${ADMIN_UI_HSTS_MAX_AGE}/'\"$ADMIN_UI_HSTS_MAX_AGE\"'/g'\n",
        encoding="utf-8",
    )
    (stub_bin / "envsubst").chmod(0o755)
    if with_certificate:
        (cert_dir / "admin-ui.crt").write_text("fixture certificate", encoding="utf-8")
        (cert_dir / "admin-ui.key").write_text("fixture private key", encoding="utf-8")

    env = os.environ.copy()
    env.update(
        {
            "ADMIN_UI_SCHEME": scheme,
            "SWG_MGMT_IP": management_ip,
            "ADMIN_UI_NGINX_TEMPLATE_DIR": str(template_dir),
            "ADMIN_UI_NGINX_CONF_DIR": str(conf_dir),
            "ADMIN_UI_HTML_DIR": str(html_dir),
            "ADMIN_UI_CERT_PATH": str(cert_dir / "admin-ui.crt"),
            "ADMIN_UI_KEY_PATH": str(cert_dir / "admin-ui.key"),
            "ADMIN_UI_HTTP_HATCH": "1" if http_hatch else "0",
            "PATH": f"{stub_bin}:{env['PATH']}",
        }
    )
    return subprocess.run(
        ["/bin/sh", str(ROOT / "admin-ui" / "docker-entrypoint.sh"), "true"],
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )


def test_admin_ui_scheme_config_defaults_and_validation():
    assert certificate_config("", "", "/certs/admin-ui.crt", "/certs/admin-ui.key")[
        "admin_ui_scheme"
    ] == "http"
    assert certificate_config(
        "https", "192.0.2.10", "/certs/admin-ui.crt", "/certs/admin-ui.key"
    )["admin_ui_mgmt_ip"] == "192.0.2.10"
    with pytest.raises(ValueError, match="SWG_MGMT_IP is required"):
        certificate_config("https", "", "/certs/admin-ui.crt", "/certs/admin-ui.key")
    with pytest.raises(ValueError, match="valid IPv4"):
        certificate_config("https", "not-an-ip", "/certs/admin-ui.crt", "/certs/admin-ui.key")
    with pytest.raises(ValueError, match="ADMIN_UI_SCHEME"):
        certificate_config("ftp", "192.0.2.10", "/certs/admin-ui.crt", "/certs/admin-ui.key")


def test_nginx_entrypoint_keeps_http_mode_unchanged(tmp_path: Path):
    result = _render_nginx(tmp_path, scheme="http", with_certificate=False)
    assert result.returncode == 0, result.stderr
    rendered = (tmp_path / "conf" / "default.conf").read_text(encoding="utf-8")
    assert rendered == (ROOT / "admin-ui" / "nginx.prod.conf").read_text(encoding="utf-8")


def test_nginx_https_mode_uses_fixed_management_redirect_and_hsts_on_tls_only(tmp_path: Path):
    result = _render_nginx(tmp_path, scheme="https")
    assert result.returncode == 0, result.stderr
    rendered = (tmp_path / "conf" / "default.conf").read_text(encoding="utf-8")
    redirect_server = rendered.split("\n}\n", 1)[0]
    assert "return 308 https://192.0.2.10:8443$request_uri;" in redirect_server
    assert "$host" not in redirect_server
    assert "Strict-Transport-Security" not in redirect_server
    assert "listen 8443 ssl;" in rendered
    assert "http2 on;" in rendered
    assert "include /etc/nginx/conf.d/security-headers.inc;" in rendered
    assert "ssl_session_tickets off;" in rendered
    for location in ("/realms/", "/resources/", "/js/"):
        start = rendered.index(f"location ^~ {location}")
        end = rendered.index("\n    }", start)
        assert "proxy_pass $keycloak_upstream;" in rendered[start:end]


def test_nginx_https_hatch_serves_http_login_and_keeps_tls(tmp_path: Path):
    result = _render_nginx(tmp_path, scheme="https", http_hatch=True)
    assert result.returncode == 0, result.stderr
    rendered = (tmp_path / "conf" / "default.conf").read_text(encoding="utf-8")
    assert "listen 8080;" in rendered
    assert "listen 8443 ssl;" in rendered
    assert "return 308" not in rendered
    assert "root /usr/share/nginx/html;" in rendered


def test_nginx_https_mode_fails_clearly_without_certificate(tmp_path: Path):
    result = _render_nginx(tmp_path, scheme="https", with_certificate=False)
    assert result.returncode != 0
    assert "HTTPS Admin UI certificate is missing" in result.stderr


def test_nginx_https_mode_rejects_non_ipv4_management_address(tmp_path: Path):
    result = _render_nginx(tmp_path, scheme="https", management_ip="evil.example")
    assert result.returncode != 0
    assert "SWG_MGMT_IP must be a valid IPv4 address" in result.stderr


def test_https_keycloak_init_overlay_passes_plane_env_vars():
    overlay = (ROOT / "compose" / "admin-ui-https.yml").read_text(encoding="utf-8")
    assert "keycloak-init:" in overlay
    section = overlay.split("keycloak-init:", 1)[1].split("\n\n", 1)[0]
    assert "SWG_MGMT_IP=${SWG_MGMT_IP" in section
    assert "SWG_ADMIN_FQDN=${SWG_ADMIN_FQDN" in section


def test_https_keycloak_client_origin_is_scheme_aware_and_strict(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("SWG_ADMIN_FQDN", "admin.example.test")
    redirects, origins = admin_ui_client_urls("https://admin.example.test:8443")
    assert "https://admin.example.test:8443/callback" in redirects
    assert "https://admin.example.test:8443/login" in redirects
    assert not any(u.endswith("/*") for u in redirects)
    assert "https://192.0.2.10:8443" in origins
    assert "https://admin.example.test:8443" in origins
    with pytest.raises(ValueError, match="ADMIN_UI_ORIGIN"):
        admin_ui_client_urls("https://example.test/unexpected-path")


def test_https_compose_does_not_mount_ca_private_key_into_admin_ui():
    overlay = ROOT / "compose" / "admin-ui-https.yml"
    text = overlay.read_text(encoding="utf-8")
    assert "./certs/admin-ui:/certs:ro" in text
    assert "ADMIN_UI_CERT_PATH=/certs/admin-ui.crt" in text
    assert "ADMIN_UI_CERT_PATH=/certs/admin-ui/admin-ui.crt" in text
    assert "./certs/admin-ui.crt" not in text
    assert "ca.key" not in text


def test_notification_grafana_link_uses_admin_ui_scheme(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setenv("ADMIN_UI_SCHEME", "https")
    assert _operator_links()["grafana"] == "https://192.0.2.10:8443/grafana/"


def test_compose_argv_selects_https_overlay_only_when_enabled():
    script = ROOT / "scripts" / "appliance" / "deploy-appliance.sh"
    for scheme, wants_overlay in (("http", False), ("https", True)):
        env = os.environ.copy()
        env.update({"ADMIN_UI_SCHEME": scheme, "SWG_MGMT_IP": "192.0.2.10"})
        result = subprocess.run(
            ["bash", str(script), "--layout", "ha", "--print-compose"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert ("compose/admin-ui-https.yml" in result.stdout) is wants_overlay


def test_admin_ui_leaf_uses_pilot_ca_and_management_ip(tmp_path: Path):
    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    ca_cert = cert_dir / "ca.crt"
    ca_key = cert_dir / "ca.key"
    ca_cert_pem, ca_key_pem = generate_ca_pem("Test Pilot CA", key_size=2048)
    ca_cert.write_text(ca_cert_pem, encoding="utf-8")
    ca_key.write_text(ca_key_pem, encoding="utf-8")

    cfg = certificate_config(
        "https", "192.0.2.10", str(cert_dir / "admin-ui.crt"), str(cert_dir / "admin-ui.key")
    )
    cfg.update(
        {
            "ca_cert": ca_cert,
            "ca_key": ca_key,
            "rotate_before_days": 7,
            "health_timeout": 1,
            "health_poll": 0.01,
        }
    )
    assert run_admin_ui_leaf_rotation(cfg, _NoDockerClient())
    cert_path = cfg["admin_ui_cert"]
    key_path = cfg["admin_ui_key"]
    leaf = x509.load_pem_x509_certificate(cert_path.read_bytes())
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert x509.IPAddress(ipaddress.ip_address("192.0.2.10")) in sans
    assert leaf.issuer == x509.load_pem_x509_certificate(ca_cert.read_bytes()).subject
    assert key_path.stat().st_mode & 0o777 == 0o600

    original_cert = cert_path.read_bytes()
    original_key = key_path.read_bytes()
    assert run_admin_ui_leaf_rotation(cfg, _NoDockerClient())
    assert cert_path.read_bytes() == original_cert
    assert key_path.read_bytes() == original_key
