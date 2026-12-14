"""swg-admin MVP-2 read verbs (argparse only, no live HA)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"


def _load_cli():
    spec = importlib.util.spec_from_file_location("swg_admin_cli_mvp2", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_parser_show_mvp2_verbs():
    mod = _load_cli()
    parser = mod.build_parser()
    license_args = parser.parse_args(["show", "license"])
    assert license_args.show_cmd == "license"
    ldap = parser.parse_args(["show", "identity", "ldap"])
    assert ldap.show_cmd == "identity"
    assert ldap.show_identity_cmd == "ldap"
    assert not hasattr(ldap, "bind_password")
    rbi = parser.parse_args(["show", "rbi"])
    assert rbi.show_cmd == "rbi"
    verify = parser.parse_args(["show", "audit", "--verify"])
    assert verify.show_cmd == "audit"
    assert verify.verify is True
    listed = parser.parse_args(["show", "audit", "--limit", "5"])
    assert listed.verify is False
    assert listed.limit == 5
    sku = parser.parse_args(["show", "sku"])
    assert sku.show_cmd == "sku"
    alias = parser.parse_args(["sku", "show"])
    assert alias.command == "sku"
    assert alias.sku_cmd == "show"


def test_parser_rejects_sku_apply():
    mod = _load_cli()
    parser = mod.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["show", "sku", "--apply", "--confirm"])
    with pytest.raises(SystemExit):
        parser.parse_args(["sku", "show", "--apply", "--confirm"])
    with pytest.raises(SystemExit):
        parser.parse_args(["show", "identity", "ldap", "--bind-password", "secret"])


def test_redact_secrets_strips_bind_password():
    mod = _load_cli()
    payload = {
        "configured": True,
        "bind_dn": "cn=reader,dc=example",
        "bind_password": "hunter2",
        "nested": {"bindCredential": "also-secret", "users_dn": "ou=people"},
    }
    redacted = mod._redact_secrets(payload)
    assert redacted["bind_password"] == "***"
    assert redacted["nested"]["bindCredential"] == "***"
    assert redacted["bind_dn"] == "cn=reader,dc=example"
    assert redacted["nested"]["users_dn"] == "ou=people"


def test_cli_help_lists_mvp2_verbs():
    mod = _load_cli()
    show = subprocess.run(
        [sys.executable, str(CLI), "show", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert show.returncode == 0
    for verb in ("license", "identity", "rbi", "audit", "sku"):
        assert verb in show.stdout
    identity = subprocess.run(
        [sys.executable, str(CLI), "show", "identity", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert identity.returncode == 0
    assert "ldap" in identity.stdout
    audit = subprocess.run(
        [sys.executable, str(CLI), "show", "audit", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert audit.returncode == 0
    assert "--verify" in audit.stdout
    sku = subprocess.run(
        [sys.executable, str(CLI), "sku", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert sku.returncode == 0
    assert "show" in sku.stdout
    sku_ns = mod.build_parser().parse_args(["sku", "show"])
    show_ns = mod.build_parser().parse_args(["show", "sku"])
    assert getattr(sku_ns, "apply", None) is None
    assert getattr(show_ns, "apply", None) is None


def test_live_stack_from_names():
    mod = _load_cli()
    assert mod._live_stack_from_names({"swg-project-sidecar-a-1"}) == "appliance"
    assert mod._live_stack_from_names({"swg-project-sidecar-1"}) == "single"
    assert mod._live_stack_from_names(set()) == "single"


def test_parser_network_isolation_and_desired():
    mod = _load_cli()
    parser = mod.build_parser()
    show = parser.parse_args(["show", "network", "isolation"])
    assert show.show_cmd == "network"
    assert show.show_network_cmd == "isolation"
    iso = parser.parse_args(["configure", "network", "isolation", "--mode", "isolated"])
    assert iso.network_cmd == "isolation"
    assert iso.mode == "isolated"
    desired = parser.parse_args(["configure", "network", "desired", "--file", "desired.json"])
    assert desired.network_cmd == "desired"
    assert desired.file == "desired.json"
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "network", "isolation", "--mode", "split"])
