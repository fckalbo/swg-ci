"""swg-admin SSH / endpoints / DLP / directory verbs (argparse only, no live HA)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"


def _load_cli():
    spec = importlib.util.spec_from_file_location("swg_admin_cli_ssh_dlp", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_parser_show_and_configure_admin_ui():
    mod = _load_cli()
    parser = mod.build_parser()
    shown = parser.parse_args(["show", "admin-ui"])
    assert shown.show_cmd == "admin-ui"
    scheme = parser.parse_args(
        ["configure", "admin-ui", "scheme", "--scheme", "https", "--confirm"]
    )
    assert scheme.configure_cmd == "admin-ui"
    assert scheme.admin_ui_cmd == "scheme"
    assert scheme.scheme == "https"
    assert scheme.confirm is True
    hatch = parser.parse_args(["configure", "admin-ui", "hatch", "--hours", "2"])
    assert hatch.admin_ui_cmd == "hatch"
    assert hatch.hours == 2.0
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "admin-ui", "scheme", "--scheme", "http"])
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "admin-ui", "scheme", "--scheme", "https"])


def test_parser_show_ssh_endpoints_dlp_computers():
    mod = _load_cli()
    parser = mod.build_parser()
    ssh = parser.parse_args(["show", "ssh"])
    assert ssh.show_cmd == "ssh"
    endpoints = parser.parse_args(["show", "endpoints", "--skip", "0", "--limit", "25"])
    assert endpoints.show_cmd == "endpoints"
    assert endpoints.skip == 0
    assert endpoints.limit == 25
    policy = parser.parse_args(["show", "dlp", "policy"])
    assert policy.show_dlp_cmd == "policy"
    fps = parser.parse_args(["show", "dlp", "fingerprints"])
    assert fps.show_dlp_cmd == "fingerprints"
    exc = parser.parse_args(["show", "dlp", "exceptions"])
    assert exc.show_dlp_cmd == "exceptions"
    computers = parser.parse_args(["show", "identity", "computers", "--search", "WIN"])
    assert computers.show_identity_cmd == "computers"
    assert computers.search == "WIN"


def test_parser_configure_ssh_mode_and_rejects_password():
    mod = _load_cli()
    parser = mod.build_parser()
    mode = parser.parse_args(["configure", "ssh", "mode", "--mode", "readonly", "--hours", "4"])
    assert mode.configure_cmd == "ssh"
    assert mode.ssh_cmd == "mode"
    assert mode.mode == "readonly"
    assert mode.hours == 4.0
    assert not hasattr(mode, "password")
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "ssh", "mode"])
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "ssh", "mode", "--mode", "readonly", "--password", "secret"])
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "ssh", "password"])


def test_computers_dn_from_users_dn_and_redact_passwords():
    mod = _load_cli()
    users = "CN=Users,OU=Users,OU=SWG-Lab,DC=swg,DC=local"
    assert (
        mod.computers_dn_from_users_dn(users)
        == "CN=Users,OU=Computers,OU=SWG-Lab,DC=swg,DC=local"
    )
    assert (
        mod.computers_dn_from_users_dn("OU=Users,DC=swg,DC=local")
        == "OU=Computers,DC=swg,DC=local"
    )
    redacted = mod._redact_secrets(
        {
            "mode": "readonly",
            "password_set": True,
            "password": "hunter2",
            "current_password": "old",
            "confirm_password": "new",
        }
    )
    assert redacted["mode"] == "readonly"
    assert redacted["password_set"] is True
    assert redacted["password"] == "***"
    assert redacted["current_password"] == "***"
    assert redacted["confirm_password"] == "***"


def test_cli_help_lists_ssh_endpoints_dlp_computers():
    show = subprocess.run(
        [sys.executable, str(CLI), "show", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert show.returncode == 0
    for verb in ("ssh", "endpoints", "dlp", "identity"):
        assert verb in show.stdout
    dlp = subprocess.run(
        [sys.executable, str(CLI), "show", "dlp", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dlp.returncode == 0
    for sub in ("policy", "fingerprints", "exceptions"):
        assert sub in dlp.stdout
    identity = subprocess.run(
        [sys.executable, str(CLI), "show", "identity", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert identity.returncode == 0
    assert "computers" in identity.stdout
    ssh_cfg = subprocess.run(
        [sys.executable, str(CLI), "configure", "ssh", "mode", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ssh_cfg.returncode == 0
    assert "--mode" in ssh_cfg.stdout
    assert "--hours" in ssh_cfg.stdout
    assert "password" not in ssh_cfg.stdout.lower()
