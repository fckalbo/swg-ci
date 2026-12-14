"""Live: Envoy serves a rotated leaf without a restart (W2-K2, the rotator has no Docker socket).

A real Envoy (the pinned image) starts from a configuration whose TLS stanza is the one the
product renders into listeners.yaml, with the product's mounts: the static SDS file at
/etc/envoy/sds/leaf.yaml and the three-file folder at /etc/envoy/certs. The leaf is then
replaced exactly the way the certificate manager does it (certificate renamed into place, key
renamed into place, then the product's own `sync_envoy_certs_copy`).

It proves:
- the new leaf is presented within 10 s, by the same Envoy process;
- no handshake fails and nothing but the old or the new leaf is presented during the hand-over;
- a sync that only re-publishes the folder (as a CA activation does) leaves the next rotation working;
- the folder still holds exactly server.crt, server.key and ca.crt.

Needs Docker, the pinned Envoy image locally (no pull) and a private network in
10.213.0.0/16. AMASTAN_REQUIRE_LIVE=1 makes a missing tool a failure instead of a skip.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile
import textwrap
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/scripts"))
sys.path.insert(0, str(ROOT / "scripts/runtime"))

import live_tls_helpers as h  # noqa: E402

ENVOY_IMAGE = "envoyproxy/envoy:v1.30-latest@sha256:b5cc70f5fe5503858817e897ae1da5d873dc32cbc493790b4e330b8a42c4af9d"
TEMPLATE = ROOT / "sidecar/app/templates/listeners.yaml.j2"
SDS_FILE = ROOT / "config/envoy-sds-leaf.yaml"


def _unavailable(reason: str) -> None:
    if h.REQUIRE:
        pytest.fail(reason)
    pytest.skip(reason)


def _product_sds_stanza() -> str:
    """The `tls_certificate_sds_secret_configs` entry exactly as listeners.yaml.j2 renders it."""
    text = TEMPLATE.read_text(encoding="utf-8")
    m = re.search(r"(?m)^( *)tls_certificate_sds_secret_configs:\n((?:\1 *- .*\n|\1  .*\n)+)", text)
    assert m, "listeners.yaml.j2 no longer has a tls_certificate_sds_secret_configs block"
    stanza = textwrap.dedent(m.group(2))
    assert "/etc/envoy/sds/leaf.yaml" in stanza, stanza
    assert "{{" not in stanza and "{%" not in stanza, "the stanza is templated; render it instead"
    return stanza


def _envoy_config(listen_ip: str) -> str:
    stanza = textwrap.indent(_product_sds_stanza(), " " * 12)
    # SDS needs a node identity, as the product's bootstrap templates give Envoy one.
    return f"""\
node:
  id: live-test
  cluster: live-test
admin:
  address:
    socket_address: {{address: 127.0.0.1, port_value: 9901}}
static_resources:
  listeners:
  - name: https_listener
    address:
      socket_address: {{address: {listen_ip}, port_value: 8443}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: live
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes:
              - match: {{prefix: "/"}}
                direct_response: {{status: 200, body: {{inline_string: "ok"}}}}
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_certificate_sds_secret_configs:
{stanza}"""


def _promote_like_the_rotator(certs: Path, new_crt: Path, new_key: Path) -> None:
    """leaf_rotator.py: rename the certificate into place, then the key, key 0640, then sync."""
    from certmgmt.ca_lifecycle import sync_envoy_certs_copy

    stage_crt, stage_key = certs / ".stage.server.crt", certs / ".stage.server.key"
    shutil.copyfile(new_crt, stage_crt)
    shutil.copyfile(new_key, stage_key)
    os.replace(stage_crt, certs / "server.crt")
    os.replace(stage_key, certs / "server.key")
    os.chmod(certs / "server.key", 0o640)
    sync_envoy_certs_copy(certs_dir=certs, strict=True)


def test_a_rotated_leaf_is_served_by_the_same_envoy_within_ten_seconds() -> None:
    if not shutil.which("docker") or not shutil.which("openssl"):
        _unavailable("docker and openssl are needed")
    if not h.image_present(ENVOY_IMAGE):
        _unavailable(f"image {ENVOY_IMAGE} is not present locally (this test never pulls)")
    from certmgmt.ca_lifecycle import sync_envoy_certs_copy

    tag = f"w2k2-sds-{os.getpid()}"
    name = f"{tag}-envoy"
    net = None
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR") or None) as tmp:
        work = Path(tmp)
        os.chmod(work, 0o755)
        certs, made = work / "certs", work / "made"
        certs.mkdir()
        made.mkdir()
        try:
            net, prefix = h.create_network(tag)
            ip = f"{prefix}.10"
            ca_crt, ca_key = h.make_ca(made)
            leaves = [h.make_leaf(made, f"leaf{i}", ca_crt, ca_key, ip) for i in (1, 2, 3)]
            shutil.copyfile(ca_crt, certs / "ca.crt")
            shutil.copyfile(leaves[0][0], certs / "server.crt")
            shutil.copyfile(leaves[0][1], certs / "server.key")
            os.chmod(certs / "server.key", 0o640)
            sync_envoy_certs_copy(certs_dir=certs, strict=True)
            envoy_dir = certs / "envoy"
            assert sorted(p.name for p in envoy_dir.iterdir()) == ["ca.crt", "server.crt", "server.key"]

            cfg = work / "envoy.yaml"
            cfg.write_text(_envoy_config(ip), encoding="utf-8")
            os.chmod(cfg, 0o644)
            r = h.run(
                "docker", "run", "-d", "--name", name, "--network", net, "--ip", ip, "--pull", "never",
                "--memory", "512m", "-e", "ENVOY_UID=0",
                "-v", f"{envoy_dir}:/etc/envoy/certs:ro",
                "-v", f"{SDS_FILE}:/etc/envoy/sds/leaf.yaml:ro",
                "-v", f"{cfg}:/etc/envoy/envoy.yaml:ro",
                ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart", check=False,
            )
            assert r.returncode == 0, r.stderr

            def logs() -> str:
                return h.run("docker", "logs", name, check=False).stderr[-3000:]

            first = h.wait_served(ip, 8443, h.der_of(leaves[0][0]), 60)
            assert first is not None, f"Envoy never presented the first leaf:\n{logs()}"
            pid, started = h.container_state(name)

            # --- rotation 1, with a client hammering the listener across the hand-over
            old, new = h.der_of(leaves[0][0]), h.der_of(leaves[1][0])
            seen: list[bytes | None] = []
            stop = threading.Event()

            def hammer() -> None:
                while not stop.is_set():
                    seen.append(h.served_der(ip, 8443, timeout=3))

            t = threading.Thread(target=hammer, daemon=True)
            t.start()
            time.sleep(0.5)
            _promote_like_the_rotator(certs, *leaves[1])
            took = h.wait_served(ip, 8443, new, 10)
            time.sleep(0.5)
            stop.set()
            t.join(timeout=10)
            assert took is not None, f"the new leaf was not presented within 10 s:\n{logs()}"
            assert len(seen) >= 10, f"too few handshakes to say anything: {len(seen)}"
            assert None not in seen, f"{seen.count(None)} of {len(seen)} handshakes failed during the hand-over"
            assert set(seen) <= {old, new}, "something other than the old or the new leaf was presented"
            assert seen[-1] == new
            assert h.container_state(name) == (pid, started), "Envoy was restarted"

            # --- a sync that only re-publishes the folder (CA activation), then rotation 2
            shutil.copyfile(ca_crt, certs / ".stage.ca.crt")
            os.replace(certs / ".stage.ca.crt", certs / "ca.crt")
            sync_envoy_certs_copy(certs_dir=certs, strict=True)
            time.sleep(1.0)
            assert h.served_der(ip, 8443) == new, "a re-publish of the same leaf changed what is served"
            _promote_like_the_rotator(certs, *leaves[2])
            took2 = h.wait_served(ip, 8443, h.der_of(leaves[2][0]), 10)
            assert took2 is not None, f"the rotation after a CA-style sync was not picked up:\n{logs()}"
            assert h.container_state(name) == (pid, started), "Envoy was restarted"
            assert sorted(p.name for p in envoy_dir.iterdir()) == ["ca.crt", "server.crt", "server.key"]
            print(f"SDS reload: first rotation served after {took:.1f} s over {len(seen)} handshakes "
                  f"(0 failed), second after {took2:.1f} s; Envoy pid {pid} unchanged")
        finally:
            h.remove(containers=(name,), network=net)
