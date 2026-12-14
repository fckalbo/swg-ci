"""W2-J / F-103: detect dead Envoy fast; never cut healthy sessions; leave :8443 alone.

F-346: ``haproxy -c`` runs via the pinned ``haproxy:2.9`` image (not a host binary). When
``AMASTAN_REQUIRE_LIVE=1``, a missing Docker CLI or missing local image is a failure, not a skip.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
STANDARD = ROOT / "config" / "haproxy" / "haproxy-standard.cfg"
HA = ROOT / "config" / "haproxy.cfg"
COMPOSE = ROOT / "docker-compose.yml"
COMPOSE_FILES = [
    ROOT / "docker-compose.yml",
    ROOT / "docker-compose.lab-appliance.yml",
    ROOT / "compose" / "layout" / "standard.yml",
    ROOT / "compose" / "layout" / "lite.yml",
]

# Golden :8443 blocks as on programme/r1.1.0 (no git required).
_GOLDEN_HA_FE = """\
frontend fe_sidecar_tls
    bind *:8443 ssl crt /usr/local/etc/haproxy/certs/sidecar-8443.pem alpn http/1.1
    mode http
    option httplog
    # W3-R1 r4 (P0-1, P1-2): the sidecar keys appeals and remote-browser launch tokens on the
    # browser's address and believes X-Forwarded-For only from this proxy (TRUSTED_TLS_PROXY_IPS),
    # right-most entry. Overwrite whatever the client sent with the TCP source; drop a client's
    # x-envoy-external-address (no Envoy on this hop).
    http-request set-header X-Forwarded-For %[src]
    http-request del-header X-Envoy-External-Address
    # pf15-B / R15: /appeal* lives on classify :8000; /pilot/* stays on full-pilot :8002.
    acl is_appeal path_beg /appeal
    use_backend be_sidecar_classify if is_appeal
    default_backend be_sidecar_http
"""

_GOLDEN_HA_CLASSIFY = """\
backend be_sidecar_classify
    mode http
    option httpchk GET /health
    http-check expect status 200
    default-server inter 2s fall 3 rise 2
    # Appeals / RBI launch under /appeal* (classify app). Control replicas a/b mount classify
    # and trust TRUSTED_TLS_PROXY_IPS; enroll on HTTP :8010 stays sidecar-a (frozen baseline).
    server sidecar_a sidecar-a:8000 check resolvers docker init-addr last,libc,none resolve-prefer ipv4
    server sidecar_b sidecar-b:8000 check backup resolvers docker init-addr last,libc,none resolve-prefer ipv4
"""

_GOLDEN_HA_BE = """\
backend be_sidecar_http
    mode http
    option httpchk GET /health
    http-check expect status 200
    default-server inter 2s fall 3 rise 2
    # S-2 Option A: TLS :8443 /pilot/* hits the full-pilot listener (8002), not HTTP enrol (8001).
    server sidecar_a sidecar-a:8002 check resolvers docker init-addr last,libc,none resolve-prefer ipv4
    # S4: sidecar-b takes over the :8443 control plane when sidecar-a is down (same 8002
    # listener; device tokens live in Redis/Mongo). Enroll on HTTP :8010 stays sidecar-a (frozen baseline).
    server sidecar_b sidecar-b:8002 check backup resolvers docker init-addr last,libc,none resolve-prefer ipv4
"""

_GOLDEN_STD_FE = """\
frontend fe_sidecar_tls
    bind *:8443 ssl crt /usr/local/etc/haproxy/certs/sidecar-8443.pem alpn http/1.1
    mode http
    option httplog
    # W3-R1 r4 (P0-1, P1-2): the sidecar keys appeals and remote-browser launch tokens on the
    # browser's address and believes X-Forwarded-For only from this proxy (TRUSTED_TLS_PROXY_IPS),
    # right-most entry. Overwrite whatever the client sent with the TCP source; drop a client's
    # x-envoy-external-address (no Envoy on this hop).
    http-request set-header X-Forwarded-For %[src]
    http-request del-header X-Envoy-External-Address
    # pf15-B / R15: /appeal* lives on classify :8000; /pilot/* stays on full-pilot :8002.
    acl is_appeal path_beg /appeal
    use_backend be_sidecar_classify if is_appeal
    default_backend be_sidecar_http
"""

_GOLDEN_STD_CLASSIFY = """\
backend be_sidecar_classify
    mode http
    option httpchk GET /health
    http-check expect status 200
    default-server inter 2s fall 3 rise 2
    # Appeals / RBI launch under /appeal* (classify app on :8000).
    server sidecar_a sidecar-a:8000 check resolvers docker init-addr last,libc,none resolve-prefer ipv4
"""

_GOLDEN_STD_BE = """\
backend be_sidecar_http
    mode http
    option httpchk GET /health
    http-check expect status 200
    default-server inter 2s fall 3 rise 2
    # Standard: single sidecar-a (role=all). No sidecar-b backup. S-2 /pilot/* is 8002 when bound.
    server sidecar_a sidecar-a:8002 check resolvers docker init-addr last,libc,none resolve-prefer ipv4
"""

# :8010-related comments that must stay (enrolment is not HAProxy's publish).
_GOLDEN_HA_8010_LINES = (
    "# Sidecar TLS second listener. HTTP :8010 stays the enroll default.",
    "# listener; device tokens live in Redis/Mongo). Enroll on HTTP :8010 stays sidecar-a (frozen baseline).",
)
_GOLDEN_STD_8010_LINES = (
    "# Planes unchanged: HAProxy binds data-plane :80/:443/:8443 only (enrolment is sidecar-a's own HTTP :8010 publish).",
    "# Sidecar TLS second listener. HTTP :8010 stays the enroll default (frozen baseline).",
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _extract_block(text: str, header: str) -> str:
    lines = text.splitlines(keepends=True)
    start = None
    for i, line in enumerate(lines):
        if line.startswith(header):
            start = i
            break
    assert start is not None, header
    out = [lines[start]]
    for line in lines[start + 1 :]:
        if re.match(r"^(frontend|backend|global|defaults|resolvers)\b", line):
            break
        out.append(line)
    return "".join(out)


def _pinned_haproxy_image() -> str:
    m = re.search(r"^\s+image: (haproxy:\S+)$", _read(COMPOSE), re.M)
    assert m, "haproxy image pin not found in docker-compose.yml"
    return m.group(1)


def _require_live_or_skip(why: str) -> None:
    """F-346: missing Docker/image skips off-gate; AMASTAN_REQUIRE_LIVE=1 turns it into a failure."""
    if os.environ.get("AMASTAN_REQUIRE_LIVE") == "1":
        raise AssertionError(f"AMASTAN_REQUIRE_LIVE=1 but this live proof cannot run: {why}")
    pytest.skip(why)


@pytest.mark.parametrize("path", [STANDARD, HA], ids=["standard", "ha"])
def test_no_shutdown_sessions_anywhere(path: Path) -> None:
    for line in _read(path).splitlines():
        code = line.split("#", 1)[0]
        assert "shutdown-sessions" not in code, line
        assert "on-marked-down" not in code, line


@pytest.mark.parametrize("path", [STANDARD, HA], ids=["standard", "ha"])
def test_global_connect_and_sidecar_check_restored(path: Path) -> None:
    text = _read(path)
    assert "timeout connect 5s" in text
    for name in ("backend be_sidecar_http", "backend be_sidecar_classify"):
        sidecar = _extract_block(text, name)
        assert "inter 2s fall 3 rise 2" in sidecar, name


@pytest.mark.parametrize("path", [STANDARD, HA], ids=["standard", "ha"])
def test_envoy_fast_checks_and_redispatch_where_two(path: Path) -> None:
    text = _read(path)
    for name in ("backend be_envoy_http", "backend be_envoy_https"):
        block = _extract_block(text, name)
        # W2-PF3: the 3 s bound holds for a client that waits for its answer (QA's way):
        # a request already sent to a dead Envoy waits 2 x 500 ms, not 4 x 1 s.
        assert "inter 500ms fastinter 250ms fall 2 rise 2" in block
        assert "timeout check 500ms" in block
        assert "timeout connect 500ms" in block
        assert re.search(r"(?m)^\s*retries 1\s*$", block), block
    if path == HA:
        assert "option redispatch" in _extract_block(text, "backend be_envoy_http")
        assert "option redispatch" in _extract_block(text, "backend be_envoy_https")


def test_compose_never_publishes_8404_on_host() -> None:
    for path in COMPOSE_FILES:
        if not path.is_file():
            continue
        for line in _read(path).splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if "8404" not in stripped:
                continue
            if re.search(r"(^|\s)-\s*['\"]?[^#]*8404", stripped) or re.search(
                r"published:\s*8404\b|target:\s*8404\b", stripped
            ):
                raise AssertionError(f"{path}: publishes 8404 on a host address: {line}")


def test_8443_control_path_matches_programme_aside_from_f103() -> None:
    """:8443 frontend/backends match programme golden text (no git / branch name)."""
    ha = _read(HA)
    std = _read(STANDARD)
    assert _extract_block(ha, "frontend fe_sidecar_tls").rstrip() + "\n" == _GOLDEN_HA_FE
    assert _extract_block(ha, "backend be_sidecar_classify").rstrip() + "\n" == _GOLDEN_HA_CLASSIFY
    assert _extract_block(ha, "backend be_sidecar_http").rstrip() + "\n" == _GOLDEN_HA_BE
    assert _extract_block(std, "frontend fe_sidecar_tls").rstrip() + "\n" == _GOLDEN_STD_FE
    assert _extract_block(std, "backend be_sidecar_classify").rstrip() + "\n" == _GOLDEN_STD_CLASSIFY
    assert _extract_block(std, "backend be_sidecar_http").rstrip() + "\n" == _GOLDEN_STD_BE
    for line in _GOLDEN_HA_8010_LINES:
        assert line in ha
    for line in _GOLDEN_STD_8010_LINES:
        assert line in std


def test_haproxy_self_health_frontend_present() -> None:
    for path in (STANDARD, HA):
        text = _read(path)
        assert "8404" in text
        assert "fe_haproxy_health" in text


@pytest.mark.parametrize("path", [STANDARD, HA], ids=["standard", "ha"])
def test_haproxy_c_accepts_config(path: Path, tmp_path: Path) -> None:
    """F-346: ``haproxy -c`` via the pinned ``haproxy:2.9`` image (never pull)."""
    if shutil.which("docker") is None:
        _require_live_or_skip("docker CLI not on PATH (cannot run haproxy -c via pinned image)")
    image = _pinned_haproxy_image()
    have = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True)
    if have.returncode != 0:
        _require_live_or_skip(f"pinned image {image} not in the local store (never pulled)")

    # haproxy -c opens the crt file: give it a throwaway self-signed PEM at the bind path.
    pem = tmp_path / "sidecar-8443.pem"
    key = tmp_path / "k.pem"
    crt = tmp_path / "c.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=haproxy-check", "-days", "1",
            "-keyout", str(key), "-out", str(crt),
        ],
        check=True,
        capture_output=True,
    )
    pem.write_bytes(crt.read_bytes() + key.read_bytes())
    pem.chmod(0o644)

    raw = _read(path).replace("daemon\n", "")
    cfg = tmp_path / path.name
    cfg.write_text(raw, encoding="utf-8")

    proc = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none", "--pull", "never",
            "-v", f"{cfg}:/usr/local/etc/haproxy/haproxy.cfg:ro",
            "-v", f"{pem}:/usr/local/etc/haproxy/certs/sidecar-8443.pem:ro",
            image, "haproxy", "-c", "-f", "/usr/local/etc/haproxy/haproxy.cfg",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "ALERT" not in (proc.stdout + proc.stderr), (proc.stdout, proc.stderr)
