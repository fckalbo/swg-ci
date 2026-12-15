"""W4-RB: gVisor runtime option, session controls, history, standalone F-018 defects."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from control.firewall import session_firewall_rules
from control.neko_policy import member_env, normalize_session_policy
from control.serialize import history_session
from control.session_runtime import (
    RuntimeUnavailableError,
    configured_session_runtime,
    docker_run_kwargs_for_runtime,
    resolve_session_runtime,
)
from control.start_url import merge_session_controls_policy, prepare_policy_bind

_GOBLIN_ROOT = Path(__file__).resolve().parents[2]
_FIREWALL_SH = _GOBLIN_ROOT / "scripts" / "g0-session-firewall.sh"


def test_default_session_runtime_is_runc(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GOBLIN_SESSION_RUNTIME", raising=False)
    assert configured_session_runtime() == "runc"
    assert resolve_session_runtime(runsc_ready=False) == "runc"


def test_runsc_selected_when_registered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GOBLIN_SESSION_RUNTIME", "runsc")
    assert configured_session_runtime() == "runsc"
    assert resolve_session_runtime(runsc_ready=True) == "runsc"
    kw = docker_run_kwargs_for_runtime("runsc")
    assert kw.get("runtime") == "runsc"


def test_runsc_refused_when_missing_no_silent_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GOBLIN_SESSION_RUNTIME", "runsc")
    with pytest.raises(RuntimeUnavailableError, match="runsc"):
        resolve_session_runtime(runsc_ready=False)
    # Must not fall back to runc when runsc was explicitly selected.
    with pytest.raises(RuntimeUnavailableError):
        resolve_session_runtime(runsc_ready=False)


def test_invalid_session_runtime_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GOBLIN_SESSION_RUNTIME", "kata")
    with pytest.raises(ValueError, match="GOBLIN_SESSION_RUNTIME"):
        configured_session_runtime()


def test_session_control_defaults_block_clipboard_out_upload_download() -> None:
    pol = normalize_session_policy(None)
    assert pol["clipboard_out"] is False
    assert pol["upload"] is False
    assert pol["download"] is False
    # Fail-closed on clipboard in as well unless explicitly allowed.
    assert pol["clipboard_in"] is False


def test_clipboard_in_out_are_independent() -> None:
    pol = normalize_session_policy({"clipboard_in": True, "clipboard_out": False})
    env = member_env("user", "secret", pol)
    users = json.loads(env["NEKO_MEMBER_OBJECT_USERS"])
    profile = users[0]["profile"]
    # Out blocked → Neko clipboard channel stays off (cannot exfiltrate to client).
    assert profile["can_access_clipboard"] is False
    assert env["NEKO_DESKTOP_UPLOAD_DROP"] == "false"

    pol2 = normalize_session_policy({"clipboard_in": False, "clipboard_out": True})
    env2 = member_env("user", "secret", pol2)
    users2 = json.loads(env2["NEKO_MEMBER_OBJECT_USERS"])
    assert users2[0]["profile"]["can_access_clipboard"] is True


def test_upload_and_download_controls_in_neko_and_firefox_policy() -> None:
    pol = normalize_session_policy({"upload": True, "download": False})
    env = member_env("user", "secret", pol)
    assert env["NEKO_DESKTOP_UPLOAD_DROP"] == "true"
    users = json.loads(env["NEKO_MEMBER_OBJECT_USERS"])
    assert users[0]["profile"]["can_share_media"] is True

    ff = merge_session_controls_policy({"policies": {}}, pol)
    assert ff["policies"]["DownloadRestrictions"] == 3

    pol_allow = normalize_session_policy({"download": True})
    ff_allow = merge_session_controls_policy({"policies": {}}, pol_allow)
    assert "DownloadRestrictions" not in ff_allow["policies"]


def test_prepare_policy_bind_enforces_download_block(tmp_path: Path) -> None:
    digest = "c" * 64
    image_ref = f"example/firefox@sha256:{digest}"
    bind = prepare_policy_bind(
        session_id="gbl_cccccccccccccccc",
        image_id="firefox",
        image_ref=image_ref,
        url="",
        cache_root=tmp_path,
        reader=lambda *_a, **_k: b'{"policies": {}}',
        session_controls=normalize_session_policy({"download": False}),
    )
    assert bind is not None
    doc = json.loads(bind.host_path.read_text(encoding="utf-8"))
    assert doc["policies"]["DownloadRestrictions"] == 3


def test_firewall_standalone_cli_emits_data_proxy_accept(tmp_path: Path) -> None:
    """Standalone g0 path must keep the data-proxy ACCEPT (Wave 3 defect)."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(_GOBLIN_ROOT) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    env.pop("GOBLIN_ENV_FILE", None)
    env.pop("GOBLIN_APPLIANCE", None)
    env["GOBLIN_DATA_PROXY_IP"] = "10.0.3.15"
    cmd = [
        sys.executable,
        "-m",
        "control.firewall",
        "--print",
        "--subnet",
        "172.30.0.0/24",
        "--bridge",
        "goblin-sess0",
        "--bind-ip",
        "10.0.0.50",
        "--data-proxy-ip",
        "10.0.3.15",
    ]
    out = subprocess.check_output(cmd, cwd=_GOBLIN_ROOT, env=env, text=True)
    assert "--ctorigdst 10.0.3.15" in out
    assert "--ctorigdstport 80" in out
    assert "--ctorigdstport 443" in out


def test_firewall_shell_standalone_passes_data_proxy(tmp_path: Path) -> None:
    """g0-session-firewall.sh standalone emit_rules must forward GOBLIN_DATA_PROXY_IP."""
    text = _FIREWALL_SH.read_text(encoding="utf-8")
    assert "GOBLIN_DATA_PROXY_IP" in text
    assert "--data-proxy-ip" in text


def test_firewall_appliance_and_standalone_golden_order() -> None:
    appliance = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.0.79",
        turn_enabled=False,
        proxy_ip="172.30.0.2",
        data_proxy_ip="10.0.0.79",
    )
    standalone = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.0.50",
        turn_enabled=False,
        proxy_ip=None,
        data_proxy_ip="10.0.3.15",
    )
    for rules, data in ((appliance, "10.0.0.79"), (standalone, "10.0.3.15")):
        accept_idxs = [
            i
            for i, r in enumerate(rules)
            if "--ctorigdst" in r
            and r[r.index("--ctorigdst") + 1] == data
            and "-j" in r
            and r[r.index("-j") + 1] == "ACCEPT"
        ]
        # Private-range / terminal DROPs (not the session→goblin-proxy NEW DROP).
        private_or_terminal_drops = [
            i
            for i, r in enumerate(rules)
            if r[-1] == "DROP"
            and (
                r == ["-A", "GOBLIN-SESSIONS-FWD", "-i", "goblin-sess0", "-s", "172.30.0.0/24", "-j", "DROP"]
                or any(cidr in r for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
            )
        ]
        assert accept_idxs, f"missing data-proxy ACCEPT for {data}"
        assert private_or_terminal_drops, "missing private/terminal DROP rules"
        assert max(accept_idxs) < min(private_or_terminal_drops)


def test_history_session_shape_has_controls_no_page_content() -> None:
    row = {
        "id": "gbl_aaaaaaaaaaaaaaaa",
        "image_id": "firefox",
        "connect_url": "https://example.test/s/gbl_aaaaaaaaaaaaaaaa/",
        "target_url": "https://blocked.example/path",
        "status": "dead",
        "policy_json": json.dumps(
            {
                "clipboard_in": False,
                "clipboard_out": False,
                "upload": False,
                "download": False,
                "mic": False,
            }
        ),
        "created_at": "2026-12-15T10:00:00Z",
        "expires_at": "2026-12-15T10:30:00Z",
        "destroyed_at": "2026-12-15T10:20:00Z",
        "created_by": "amastan:alice",
        "owner_hash": "abc123deadbeef",
        "session_ip": "172.30.0.10",
        "error_reason": None,
        "off_path": False,
        "oom_events": 0,
        "neko_password": "should-never-appear",
    }
    hist = history_session(row)
    assert hist["who"] == "amastan:alice"
    assert hist["pc"] == "abc123deadbeef"
    assert hist["site"] == "https://blocked.example/path"
    assert hist["started_at"] == "2026-12-15T10:00:00Z"
    assert hist["ended_at"] == "2026-12-15T10:20:00Z"
    assert hist["controls"]["clipboard_out"] is False
    assert hist["controls"]["download"] is False
    assert hist["controls"]["upload"] is False
    blob = json.dumps(hist)
    assert "neko_password" not in blob
    assert "page_content" not in blob
    assert "html" not in blob
    assert "should-never-appear" not in blob


def test_history_api_requires_auth_and_lists_controls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    from control.app import create_app
    from control.db import connect, insert_session, set_status
    from control.docker_runner import FakeRunner
    from control.settings import Settings

    db_path = tmp_path / "sessions.db"
    store = connect(db_path)
    insert_session(
        store,
        {
            "id": "gbl_bbbbbbbbbbbbbbbb",
            "image_id": "firefox",
            "connect_url": "https://hop.test/s/gbl_bbbbbbbbbbbbbbbb/",
            "target_url": "https://shop.example/",
            "status": "running",
            "off_path": False,
            "policy_json": json.dumps(normalize_session_policy(None)),
            "created_at": "2026-12-15T09:00:00Z",
            "expires_at": "2026-12-15T09:30:00Z",
            "created_by": "amastan:bob",
            "owner_hash": "pc-hash-1",
            "http_port": 9001,
            "udp_port": 52001,
            "ram_class": "firefox",
            "reserved_mib": 2560,
            "cpus": 1.5,
            "neko_password": "secret",
        },
    )
    set_status(
        store,
        "gbl_bbbbbbbbbbbbbbbb",
        "dead",
        destroyed_at="2026-12-15T09:10:00Z",
    )
    monkeypatch.setenv("GOBLIN_BIND_IP", "10.0.0.50")
    monkeypatch.setenv("GOBLIN_OPERATOR_TOKEN", "op-token-test-w4rb")
    monkeypatch.setenv("GOBLIN_HOP_TOKEN", "hop-token-test-w4rb")
    monkeypatch.setenv("GOBLIN_REQUIRE_SESSION_FIREWALL", "false")
    monkeypatch.setenv("GOBLIN_DB_PATH", str(db_path))
    settings = Settings(
        goblin_bind_ip="10.0.0.50",
        goblin_operator_token="op-token-test-w4rb",
        goblin_hop_token="hop-token-test-w4rb",
        goblin_require_session_firewall=False,
        goblin_db_path=db_path,
    )
    app = create_app(settings=settings, runner=FakeRunner(), database=store)
    client = TestClient(app)
    denied = client.get("/v1/sessions/history")
    assert denied.status_code == 401
    ok = client.get(
        "/v1/sessions/history",
        headers={"Authorization": "Bearer op-token-test-w4rb"},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert "sessions" in body
    row = body["sessions"][0]
    assert row["who"] == "amastan:bob"
    assert row["pc"] == "pc-hash-1"
    assert row["site"] == "https://shop.example/"
    assert "controls" in row
    assert "neko_password" not in row
    # Hop token is also allowed (sidecar/hop is the appliance path into Goblin).
    hop = client.get(
        "/v1/sessions/history",
        headers={"Authorization": "Bearer hop-token-test-w4rb"},
    )
    assert hop.status_code == 200


def test_standalone_applies_locked_firefox_proxy_when_data_proxy_set(
    tmp_path: Path,
) -> None:
    """F-018 DROP is unconditional; standalone must still lock Firefox to data proxy."""
    digest = "d" * 64
    image_ref = f"example/firefox@sha256:{digest}"
    bind = prepare_policy_bind(
        session_id="gbl_dddddddddddddddd",
        image_id="firefox",
        image_ref=image_ref,
        url="https://example.test/",
        cache_root=tmp_path,
        reader=lambda *_a, **_k: b'{"policies": {}}',
        data_proxy="10.0.3.15",
        require_gateway_proxy=True,
        install_ca=False,
    )
    assert bind is not None
    doc = json.loads(bind.host_path.read_text(encoding="utf-8"))
    assert doc["policies"]["Proxy"]["Locked"] is True
    assert doc["policies"]["Proxy"]["HTTPProxy"] == "10.0.3.15:80"
    assert "Certificates" not in doc["policies"]
