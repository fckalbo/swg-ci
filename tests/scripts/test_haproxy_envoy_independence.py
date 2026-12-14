"""F-083 (W1-G): HAProxy must not go down with Envoy.

HAProxy carries the device control plane (:8443 → sidecar 8002 for /pilot/*, 8000 for
/appeal*) next to the web proxy (:80/:443 → Envoy). It used to start only after Envoy was
healthy (compose ``depends_on: envoy-a: service_healthy``), so a box whose Envoy refuses to
start (W1-A: no resolver, uncovered subnet, stale config) also lost :8443. Enrolment :8010
is published by sidecar-a directly, not by HAProxy, so it never depended on this.

These tests check, on every rendered layout:
  * the haproxy service has no start dependency on any Envoy service;
  * the HAProxy configs keep resolving Envoy at run time (``resolvers`` + ``init-addr ... none``),
    so HAProxy starts with no Envoy and picks Envoy up later without a restart;
  * the web frontends answer a clean failure when no Envoy is up (503 on :80, reject on :443),
    the device frontend :8443 has no Envoy rule at all;
  * ``haproxy -c`` passes on both configs with the image the compose file pins.

The live proof (no Envoy, stubs on a private network) is tests/scripts/test_haproxy_envoy_down_live.sh.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CONFIGS = {
    "ha": ROOT / "config/haproxy.cfg",
    "standard": ROOT / "config/haproxy/haproxy-standard.cfg",
}
sys.path.insert(0, str(ROOT / "scripts/goblin"))


# --- HAProxy config text --------------------------------------------------------------------


def _sections(text: str) -> dict[str, str]:
    """``"frontend fe_http"`` -> body lines (comments stripped)."""
    out: dict[str, str] = {}
    cur = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not raw[:1].isspace():
            cur = line.strip()
            out[cur] = ""
        elif cur is not None:
            out[cur] += line.strip() + "\n"
    return out


@pytest.mark.parametrize("layout", sorted(CONFIGS))
def test_envoy_servers_resolve_at_run_time(layout):
    secs = _sections(CONFIGS[layout].read_text(encoding="utf-8"))
    assert any(k.startswith("resolvers docker") for k in secs), layout
    for be in ("backend be_envoy_http", "backend be_envoy_https"):
        servers = [ln for ln in secs[be].splitlines() if ln.startswith("server ")]
        assert servers, (layout, be)
        for ln in servers:
            assert "resolvers docker" in ln, (layout, ln)
            m = re.search(r"init-addr (\S+)", ln)
            # `none` last: an unresolvable envoy-a at start-up is not a fatal config error.
            assert m and m.group(1).split(",")[-1] == "none", (layout, ln)
            assert " check" in ln, (layout, ln)


@pytest.mark.parametrize("layout", sorted(CONFIGS))
def test_web_frontends_fail_cleanly_without_envoy(layout):
    secs = _sections(CONFIGS[layout].read_text(encoding="utf-8"))
    http = secs["frontend fe_http"]
    m = re.search(r"^use_backend (\S+) if \{ nbsrv\(be_envoy_http\) eq 0 \}$", http, re.M)
    assert m, (layout, "fe_http must switch to a proxy-down backend when no Envoy is up", http)
    down = secs[f"backend {m.group(1)}"]
    assert "mode http" in down, (layout, down)
    assert re.search(r"^http-request return status 503 ", down, re.M), (layout, down)
    https = secs["frontend fe_https"]
    assert re.search(r"^tcp-request connection reject if \{ nbsrv\(be_envoy_https\) eq 0 \}$", https, re.M), (
        layout,
        https,
    )
    # The device control plane never looks at Envoy.
    assert "envoy" not in secs["frontend fe_sidecar_tls"], layout
    assert "envoy" not in secs["backend be_sidecar_http"], layout
    assert "envoy" not in secs["backend be_sidecar_classify"], layout


@pytest.mark.parametrize("layout", sorted(CONFIGS))
def test_device_frontend_unchanged(layout):
    """Frozen Windows baseline: :8443 stays TLS; /pilot/* → 8002, /appeal* → 8000; no :8010."""
    secs = _sections(CONFIGS[layout].read_text(encoding="utf-8"))
    fe = secs["frontend fe_sidecar_tls"]
    assert "bind *:8443 ssl crt /usr/local/etc/haproxy/certs/sidecar-8443.pem alpn http/1.1" in fe, layout
    assert "path_beg /appeal" in fe, layout
    assert "use_backend be_sidecar_classify if is_appeal" in fe, layout
    assert "server sidecar_a sidecar-a:8002 " in secs["backend be_sidecar_http"], layout
    assert "server sidecar_a sidecar-a:8000 " in secs["backend be_sidecar_classify"], layout
    assert ":8010" not in CONFIGS[layout].read_text(encoding="utf-8").replace("HTTP :8010", ""), layout


# --- haproxy -c with the pinned image -----------------------------------------------------------


def _pinned_haproxy_image() -> str:
    m = re.search(r"^\s+image: (haproxy:\S+)$", (ROOT / "docker-compose.yml").read_text(encoding="utf-8"), re.M)
    assert m, "haproxy image pin not found in docker-compose.yml"
    return m.group(1)


@pytest.mark.parametrize("layout", sorted(CONFIGS))
def test_haproxy_check_passes(layout, tmp_path):
    assert shutil.which("docker"), "docker CLI required for haproxy -c (cannot verify)"
    image = _pinned_haproxy_image()
    have = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True)
    assert have.returncode == 0, f"pinned image {image} not in the local store: cannot verify (never pulled)"
    # haproxy -c opens the crt file: give it a throwaway self-signed PEM.
    pem = tmp_path / "sidecar-8443.pem"
    key = tmp_path / "k.pem"
    crt = tmp_path / "c.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=haproxy-check",
         "-days", "1", "-keyout", str(key), "-out", str(crt)],
        check=True, capture_output=True,
    )
    pem.write_bytes(crt.read_bytes() + key.read_bytes())
    pem.chmod(0o644)
    proc = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--pull", "never",
         "-v", f"{CONFIGS[layout]}:/usr/local/etc/haproxy/haproxy.cfg:ro",
         "-v", f"{pem}:/usr/local/etc/haproxy/certs/sidecar-8443.pem:ro",
         image, "haproxy", "-c", "-f", "/usr/local/etc/haproxy/haproxy.cfg"],
        capture_output=True, text=True,
    )
    # haproxy 2.9 -c prints nothing on success (only NOTICEs for unresolved names): exit code.
    assert proc.returncode == 0, (layout, proc.stdout, proc.stderr)
    assert "ALERT" not in proc.stdout + proc.stderr, (layout, proc.stdout, proc.stderr)


# --- rendered compose: no start dependency on Envoy -------------------------------------------


def _lab_ha_argv() -> list[str]:
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", text, re.M)
    assert m, "HA_COMPOSE line not found in deploy-lab-appliance-ha.sh"
    return shlex.split(m.group(1))


@pytest.fixture(scope="module")
def rendered():
    assert shutil.which("docker"), "docker CLI required for compose config (cannot verify)"
    from compose_config_test import (
        FIXTURE_ENV,
        appliance_pack_argv,
        build_compose_test_env,
        compose_argv_with_env_file,
        deploy_print_compose_argv,
        render_goblin_fixture_dir,
        run_compose_config,
    )

    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    cases = {
        "ha lab": _lab_ha_argv(),
        "standard": deploy_print_compose_argv(layout="standard"),
        "lite (appliance)": compose_argv_with_env_file(appliance_pack_argv("lite", env)),
        "community (appliance)": compose_argv_with_env_file(appliance_pack_argv("community", env)),
        "single": ["docker", "compose", "--env-file", str(FIXTURE_ENV), "-f", "docker-compose.yml",
                   "--profile", "single"],
    }
    return {label: run_compose_config(argv, env)["services"] for label, argv in cases.items()}


def test_haproxy_has_no_envoy_start_dependency(rendered):
    for label, services in rendered.items():
        if label == "single":
            continue
        assert "haproxy" in services, label
        deps = services["haproxy"].get("depends_on") or {}
        bad = {d: c for d, c in deps.items() if d.startswith("envoy")}
        assert not bad, (label, "haproxy must start without Envoy (F-083)", bad)


def test_haproxy_ports_stay_on_their_planes(rendered):
    for label, services in rendered.items():
        if label == "single":
            continue
        ports = services["haproxy"].get("ports") or []
        targets = sorted(int(p["target"]) for p in ports)
        assert 8010 not in targets, (label, "enrolment :8010 is sidecar-a's publish, not HAProxy's")
        if label != "standard":  # standard without the lab overlay is not a shipped argv
            for p in ports:
                assert p.get("host_ip") not in (None, "", "0.0.0.0", "::"), (label, p)
            assert targets == [80, 443, 8443], (label, targets)


def test_single_profile_has_no_haproxy(rendered):
    """Stated reason the single profile does not apply: it runs no HAProxy and no Envoy pair."""
    assert "haproxy" not in rendered["single"]
