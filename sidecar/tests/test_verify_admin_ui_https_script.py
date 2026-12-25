from __future__ import annotations

import os
import subprocess
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# W9-SEC1 R2: AMASTAN_RUNTIME_ENV_FORCE is test-gated in lib-runtime-env.sh: honoured only under the
# disposable-VM marker, so the script runs under it.
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"


def _fake_openssl_sh(tmp_path: Path) -> Path:
    script = tmp_path / "openssl"
    script.write_text(
        textwrap.dedent(
            r"""
            #!/usr/bin/env bash
            if [[ "$1" == s_client ]]; then
              for arg in "$@"; do
                case "$arg" in
                  -tls1_2)
                    printf '%s\n' 'CONNECTED'
                    printf '%s\n' '-----BEGIN CERTIFICATE-----'
                    exit 0
                    ;;
                  -tls1|-tls1_1)
                    printf '%s\n' 'ssl handshake failure'
                    exit 1
                    ;;
                esac
              done
            fi
            exec /usr/bin/openssl "$@"
            """
        ),
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _fake_curl_sh(tmp_path: Path, grafana_gate: str = "on") -> Path:
    """``grafana_gate``: on (401 for API calls, 302 to /login for browsers), off (Grafana answers)."""
    script = tmp_path / "curl"
    script.write_text(
        f"GRAFANA_GATE={grafana_gate}\n"
        + textwrap.dedent(
            r"""
            #!/usr/bin/env bash
            set -eu
            want_head=0
            tlsmax=""
            write_out=""
            out_file=""
            url=""
            accept=""
            redirect_url=""
            for arg in "$@"; do
              case "$arg" in
                -I|-i|-skI|-sI|-Ik) want_head=1 ;;
              esac
            done
            args=("$@")
            i=0
            while [[ $i -lt ${#args[@]} ]]; do
              arg="${args[$i]}"
              case "$arg" in
                -I|-i|-skI|-sI|-Ik) want_head=1 ;;
                --tls-max)
                  i=$((i + 1)); tlsmax="${args[$i]}"
                  ;;
                -w)
                  i=$((i + 1)); write_out="${args[$i]}"
                  ;;
                -o)
                  i=$((i + 1)); out_file="${args[$i]}"
                  ;;
                -H)
                  i=$((i + 1))
                  case "${args[$i]}" in [Aa]ccept:*) accept="${args[$i]}" ;; esac
                  ;;
                http://*|https://*) url="$arg" ;;
              esac
              i=$((i + 1))
            done
            http_code=200
            body=""
            case "$url" in
              *:8443/pilot/status)
                http_code=401
                body='{"detail":"Unauthorized"}'
                ;;
              *:8443/grafana/*)
                if [[ "$GRAFANA_GATE" == off ]]; then
                  body='<!DOCTYPE html><html><head><script>window.grafanaBootData = {}</script>'
                elif [[ "$accept" == *text/html* ]]; then
                  http_code=302
                  redirect_url="${url%%/grafana/*}/login"
                  body='<html><head><title>302 Found</title></head></html>'
                else
                  http_code=401
                  body='<html><head><title>401 Authorization Required</title></head></html>'
                fi
                ;;
              *:8443/realms/*)
                body='{"issuer":"https://192.0.2.10:8443/realms/ai-swg"}'
                ;;
              *:9099/metrics)
                body='swg_admin_ui_cert_days_to_expiry 25'
                ;;
              *:8010/health)
                body='ok'
                ;;
              http://192.0.2.11:8080*)
                exit 7
                ;;
              https://192.0.2.11:8443*)
                exit 7
                ;;
              http://*:8080*)
                http_code=308
                ;;
              https://*)
                if [[ -n "$tlsmax" && "$tlsmax" != "1.2" ]]; then
                  exit 35
                fi
                if [[ "$want_head" -eq 1 ]]; then
                  body=$(printf '%s\r\n%s\r\n%s\r\n\r\n' \
                    'HTTP/1.1 200 OK' \
                    'Strict-Transport-Security: max-age=86400' \
                    'Content-Security-Policy: default-src self')
                else
                  body='ok'
                fi
                ;;
              *)
                exit 7
                ;;
            esac
            if [[ -n "$out_file" ]]; then
              printf '%s' "$body" >"$out_file"
            elif [[ -z "$write_out" ]]; then
              printf '%s' "$body"
            fi
            if [[ -n "$write_out" ]]; then
              w="${write_out//%\{http_code\}/$http_code}"
              printf '%s' "${w//%\{redirect_url\}/$redirect_url}"
            fi
            exit 0
            """
        ),
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def test_verify_admin_ui_https_script_pass_with_fake_curl(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("ADMIN_UI_SCHEME", raising=False)
    monkeypatch.delenv("SWG_MGMT_IP", raising=False)
    monkeypatch.delenv("SWG_DATA_IP", raising=False)
    monkeypatch.setenv("AMASTAN_RUNTIME_ENV_FORCE", str(tmp_path / "runtime.env"))
    (tmp_path / "runtime.env").write_text(
        "ADMIN_UI_SCHEME=https\nSWG_MGMT_IP=192.0.2.10\nSWG_DATA_IP=192.0.2.11\n",
        encoding="utf-8",
    )
    (ROOT / "certs").mkdir(exist_ok=True)
    ca = ROOT / "certs" / "ca.crt"
    if not ca.is_file():
        ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
    _fake_curl_sh(tmp_path)
    _fake_openssl_sh(tmp_path)
    env = os.environ.copy()
    env["PATH"] = f"{tmp_path}:{env['PATH']}"
    for key in ("ADMIN_UI_SCHEME", "SWG_MGMT_IP", "SWG_DATA_IP", "SWG_ADMIN_FQDN"):
        env.pop(key, None)
    result = subprocess.run(
        [str(WITH_MARKER), "bash", str(ROOT / "scripts/appliance/verify-admin-ui-https.sh")],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout
    assert "TLS 1.0 refused" in result.stdout
    assert "TLS 1.1 refused" in result.stdout


def test_verify_admin_ui_https_script_fails_without_mgmt_ip(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("ADMIN_UI_SCHEME", raising=False)
    monkeypatch.delenv("SWG_MGMT_IP", raising=False)
    monkeypatch.delenv("SWG_DATA_IP", raising=False)
    monkeypatch.setenv("AMASTAN_RUNTIME_ENV_FORCE", str(tmp_path / "runtime.env"))
    (tmp_path / "runtime.env").write_text("ADMIN_UI_SCHEME=https\n", encoding="utf-8")
    _fake_curl_sh(tmp_path)
    env = os.environ.copy()
    env["PATH"] = f"{tmp_path}:{env['PATH']}"
    for key in ("ADMIN_UI_SCHEME", "SWG_MGMT_IP", "SWG_DATA_IP", "SWG_ADMIN_FQDN"):
        env.pop(key, None)
    result = subprocess.run(
        [str(WITH_MARKER), "bash", str(ROOT / "scripts/appliance/verify-admin-ui-https.sh")],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
    assert "SWG_MGMT_IP missing" in result.stdout


def _run_https_verify(tmp_path: Path, monkeypatch, grafana_gate: str) -> subprocess.CompletedProcess:
    monkeypatch.delenv("ADMIN_UI_SCHEME", raising=False)
    monkeypatch.setenv("AMASTAN_RUNTIME_ENV_FORCE", str(tmp_path / "runtime.env"))
    (tmp_path / "runtime.env").write_text(
        "ADMIN_UI_SCHEME=https\nSWG_MGMT_IP=192.0.2.10\nSWG_DATA_IP=192.0.2.11\n",
        encoding="utf-8",
    )
    (ROOT / "certs").mkdir(exist_ok=True)
    ca = ROOT / "certs" / "ca.crt"
    if not ca.is_file():
        ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
    _fake_curl_sh(tmp_path, grafana_gate=grafana_gate)
    _fake_openssl_sh(tmp_path)
    env = os.environ.copy()
    env["PATH"] = f"{tmp_path}:{env['PATH']}"
    for key in ("ADMIN_UI_SCHEME", "SWG_MGMT_IP", "SWG_DATA_IP", "SWG_ADMIN_FQDN"):
        env.pop(key, None)
    return subprocess.run(
        [str(WITH_MARKER), "bash", str(ROOT / "scripts/appliance/verify-admin-ui-https.sh")],
        cwd=ROOT, env=env, text=True, capture_output=True, check=False,
    )


def test_verify_grafana_gate_passes_when_gate_is_on(tmp_path: Path, monkeypatch):
    # W1-C fix round 2: the old check passed on any non-empty body, so it proved nothing.
    result = _run_https_verify(tmp_path, monkeypatch, "on")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS: /grafana/ API call without login -> 401" in result.stdout
    assert "PASS: /grafana/ browser navigation without login -> 302 to /login" in result.stdout


def test_verify_grafana_gate_fails_when_gate_is_absent(tmp_path: Path, monkeypatch):
    result = _run_https_verify(tmp_path, monkeypatch, "off")
    assert result.returncode != 0, result.stdout
    assert "FAIL: /grafana/ API call without login got 200" in result.stdout
    assert "FAIL: /grafana/ browser navigation without login got 200" in result.stdout
