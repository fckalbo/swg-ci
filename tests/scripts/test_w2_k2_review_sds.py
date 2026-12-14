"""P1-4: SDS config outside certs/envoy; pruned folder stays three files; no inline leaf in LDS-only path."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

TEMPLATES = [
    ROOT / "config/envoy.yaml.tmpl",
    ROOT / "config/envoy-a.yaml.tmpl",
    ROOT / "config/envoy-b.yaml.tmpl",
    ROOT / "config/envoy-standard.yaml.tmpl",
]


def test_leaf_sds_not_written_into_certs_envoy():
    leaf = (ROOT / "scripts/runtime/certmgmt/leaf_rotator.py").read_text(encoding="utf-8")
    assert "_write_leaf_sds" not in leaf and "leaf-sds.yaml" not in leaf, (
        "rotator must not write leaf-sds.yaml into certs/envoy"
    )
    prep = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    # May still mention the config file path, but must not install into certs/envoy/
    assert 'install -m 0644 "$ROOT/config/envoy-sds-leaf.yaml" "$d/leaf-sds.yaml"' not in prep
    assert "leaf-sds.yaml" not in (ROOT / "scripts/runtime/certmgmt/envoy_public.py").read_text(
        encoding="utf-8"
    )


def test_envoy_allowlist_still_exactly_three_cert_files():
    text = (ROOT / "scripts/runtime/certmgmt/envoy_public.py").read_text(encoding="utf-8")
    m = re.search(r"ENVOY_ALLOWLIST = frozenset\(\{([^}]+)\}\)", text)
    assert m
    names = {n.strip().strip("\"'") for n in m.group(1).split(",")}
    assert names == {"server.crt", "server.key", "ca.crt"}


def test_sds_yaml_mounted_outside_certs_envoy():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "config/envoy-sds-leaf.yaml" in text
    # Must not bind SDS as a fourth file under the certs/envoy mount alone.
    for svc in ("envoy", "envoy-a", "envoy-b"):
        m = re.search(rf"(?m)^  {svc}:\n((?:    .*\n|\n)*)", text)
        if not m:
            continue
        block = m.group(0)
        assert "certs/envoy:/etc/envoy/certs" in block or "./certs/envoy:/etc/envoy/certs" in block
        assert "envoy-sds-leaf.yaml" in block or "sds" in block.lower()


def test_listeners_use_sds_path_outside_certs_dir():
    text = (ROOT / "sidecar/app/templates/listeners.yaml.j2").read_text(encoding="utf-8")
    assert "tls_certificate_sds_secret_configs" in text
    assert "watched_directory" in text
    assert "/etc/envoy/certs" in text  # watched_directory
    assert "/etc/envoy/certs/leaf-sds.yaml" not in text
    assert "/etc/envoy/sds/" in text or "envoy-sds-leaf" in text


def test_static_templates_have_no_inline_server_leaf_on_filter_chains():
    for path in TEMPLATES:
        body = path.read_text(encoding="utf-8")
        # Inline filename leaf on a DownstreamTlsContext would bypass SDS.
        assert "server.crt" not in body or "tls_certificate_sds" in body or "amastan-envoy-leaf" in body
        assert "certificate_chain:" not in body or "tls_certificate_sds" in body


def test_rendered_static_templates_have_no_inline_leaf_filenames():
    """Leaf TLS is only served from sidecar-rendered listeners.yaml (SDS), not static LDS."""
    for path in TEMPLATES:
        body = path.read_text(encoding="utf-8")
        # Templates carry SDS comments only; no filter-chain leaf filenames.
        assert "filename: /etc/envoy/certs/server.crt" not in body
        assert "filename: /etc/envoy/certs/server.key" not in body
        assert "certificate_chain:" not in body
        assert "amastan-envoy-leaf" in body or "SDS" in body or "sds" in body.lower()
