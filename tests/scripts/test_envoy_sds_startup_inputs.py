"""A1: Envoy start refuses when SDS leaf or certs/envoy allowlist files are missing."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / "scripts/runtime/envoy-entrypoint.sh"


def _extract_require_fn() -> str:
    text = ENTRY.read_text(encoding="utf-8")
    start = text.find("require_envoy_tls_inputs()")
    assert start >= 0, "envoy-entrypoint.sh must define require_envoy_tls_inputs"
    end = text.find("\n}", start)
    assert end > start
    return text[start : end + 2]


def test_entrypoint_defines_tls_input_check_naming_missing_file():
    text = ENTRY.read_text(encoding="utf-8")
    assert "require_envoy_tls_inputs" in text
    assert "/etc/envoy/sds/leaf.yaml" in text or "AMASTAN_ENVOY_SDS_LEAF" in text
    assert "server.crt" in text and "server.key" in text and "ca.crt" in text
    assert "missing Envoy TLS input" in text or "not readable" in text


def test_require_envoy_tls_inputs_refuses_missing_sds(tmp_path: Path):
    certs = tmp_path / "certs"
    certs.mkdir()
    for name in ("server.crt", "server.key", "ca.crt"):
        (certs / name).write_text("x", encoding="utf-8")
    fn = _extract_require_fn()
    script = f"""
set -euo pipefail
refuse() {{ echo "ERROR: refusing to start Envoy: $*" >&2; exit 1; }}
{fn}
export AMASTAN_ENVOY_SDS_LEAF={tmp_path / "sds" / "leaf.yaml"}
export AMASTAN_ENVOY_CERTS_DIR={certs}
require_envoy_tls_inputs
"""
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert r.returncode != 0
    assert "leaf.yaml" in (r.stderr + r.stdout)


def test_require_envoy_tls_inputs_refuses_missing_ca(tmp_path: Path):
    sds = tmp_path / "sds"
    sds.mkdir()
    (sds / "leaf.yaml").write_text("resources: []\n", encoding="utf-8")
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "server.crt").write_text("x", encoding="utf-8")
    (certs / "server.key").write_text("x", encoding="utf-8")
    # ca.crt missing
    fn = _extract_require_fn()
    script = f"""
set -euo pipefail
refuse() {{ echo "ERROR: refusing to start Envoy: $*" >&2; exit 1; }}
{fn}
export AMASTAN_ENVOY_SDS_LEAF={sds / "leaf.yaml"}
export AMASTAN_ENVOY_CERTS_DIR={certs}
require_envoy_tls_inputs
"""
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert r.returncode != 0
    assert "ca.crt" in (r.stderr + r.stdout)


def test_require_envoy_tls_inputs_ok_when_all_present(tmp_path: Path):
    sds = tmp_path / "sds"
    sds.mkdir()
    (sds / "leaf.yaml").write_text("resources: []\n", encoding="utf-8")
    certs = tmp_path / "certs"
    certs.mkdir()
    for name in ("server.crt", "server.key", "ca.crt"):
        (certs / name).write_text("x", encoding="utf-8")
    fn = _extract_require_fn()
    script = f"""
set -euo pipefail
refuse() {{ echo "ERROR: refusing to start Envoy: $*" >&2; exit 1; }}
{fn}
export AMASTAN_ENVOY_SDS_LEAF={sds / "leaf.yaml"}
export AMASTAN_ENVOY_CERTS_DIR={certs}
require_envoy_tls_inputs
"""
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_live_harnesses_rendering_product_listeners_install_sds():
    """A2: every tests/scripts harness that renders listeners.yaml.j2 for a live Envoy tree
    must install the product SDS file the same way compose mounts it."""
    guard = (ROOT / "tests/scripts/test_proxy_internal_dest_guard.py").read_text(encoding="utf-8")
    assert "listeners.yaml.j2" in guard
    assert (
        "install_product_sds_layout" in guard
        or "envoy-sds-leaf.yaml" in guard
        or "sds/leaf.yaml" in guard
    ), "proxy_internal_dest_guard live trees must provide /etc/envoy/sds/leaf.yaml like the product"


# --- the real entrypoint, end to end (fake envoy/nft/setpriv on PATH), CTO after the host run


def _entrypoint_helpers():
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location(
        "rendering_helpers", ROOT / "tests/scripts/test_envoy_config_rendering.py"
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("rendering_helpers", mod)
    spec.loader.exec_module(mod)
    return mod


def test_envoy_starts_when_the_tls_inputs_are_there():
    h = _entrypoint_helpers()
    r = h.run_entrypoint(h.GUARDED_CONFIG, h.ROUTES_172)
    assert r.returncode == 0, r.stderr
    assert "fake envoy -c" in r.stdout


def test_a_missing_sds_file_stops_the_start_and_is_named(tmp_path: Path):
    h = _entrypoint_helpers()
    r = h.run_entrypoint(h.GUARDED_CONFIG, h.ROUTES_172, {"AMASTAN_ENVOY_SDS_LEAF": str(tmp_path / "gone.yaml")})
    assert r.returncode != 0
    assert "missing Envoy TLS input" in r.stderr and "gone.yaml" in r.stderr
    assert "fake envoy -c" not in r.stdout, "Envoy must not be started"


def test_a_proxy_guard_refusal_is_reported_before_the_tls_inputs(tmp_path: Path):
    """The security refusals keep their own message even when the TLS inputs are missing too
    (the first version of the check ran first and hid them: 15 guard tests failed on the host)."""
    h = _entrypoint_helpers()
    r = h.run_entrypoint(h.GUARDED_CONFIG, h.ROUTES_172, {"AMASTAN_ENVOY_SDS_LEAF": str(tmp_path / "gone.yaml")},
                         without=("nft",))
    assert r.returncode != 0
    assert "nft" in r.stderr and "missing Envoy TLS input" not in r.stderr
