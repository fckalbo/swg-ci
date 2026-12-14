"""swg-admin cert subcommands + Redis default (argparse only, no live HA)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"


def _load_cli():
    spec = importlib.util.spec_from_file_location("swg_admin_cli", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_redis_default_is_sentinel_master():
    mod = _load_cli()
    assert mod.REDIS_CONTAINER == "swg-project-redis-master-1"


def test_parser_show_certs_and_configure_certs():
    mod = _load_cli()
    parser = mod.build_parser()
    show = parser.parse_args(["show", "certs"])
    assert show.show_cmd == "certs"
    leaf = parser.parse_args(["configure", "certs", "leaf-rotate"])
    assert leaf.certs_cmd == "leaf-rotate"
    start = parser.parse_args(
        ["configure", "certs", "ca-start", "--common-name", "Lab MITM CA"]
    )
    assert start.certs_cmd == "ca-start"
    assert start.common_name == "Lab MITM CA"
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "certs", "ca-start"])
    confirm = parser.parse_args(["configure", "certs", "ca-confirm"])
    with pytest.raises(ValueError, match="destructive"):
        mod.execute(confirm)


def test_cli_help_lists_cert_verbs():
    show = subprocess.run(
        [sys.executable, str(CLI), "show", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert show.returncode == 0
    assert "certs" in show.stdout
    cfg = subprocess.run(
        [sys.executable, str(CLI), "configure", "certs", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg.returncode == 0
    assert "leaf-rotate" in cfg.stdout
    assert "ca-start" in cfg.stdout
    assert "ca-confirm" in cfg.stdout
    top = subprocess.run(
        [sys.executable, str(CLI), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert top.returncode == 0
    help_compact = "".join(top.stdout.split())
    assert "swg-project-redis-master-1" in help_compact
