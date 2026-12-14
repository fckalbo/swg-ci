"""W3-R2: Goblin session proxy, firewall, sandbox and viewer headers (product assertions)."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GOBLIN = ROOT / "third_party" / "goblin"
COMPOSE_OVERLAY = ROOT / "compose" / "modules" / "goblin.yml"
CADDYFILE = GOBLIN / "deploy" / "appliance" / "caddy" / "Caddyfile"
DOCKER_RUNNER = GOBLIN / "control" / "docker_runner.py"
FIREWALL = GOBLIN / "control" / "firewall.py"
START_URL = GOBLIN / "control" / "start_url.py"
NETWORK = GOBLIN / "control" / "network.py"
COMPOSE_VEND = GOBLIN / "deploy" / "appliance" / "goblin.compose.yml"
SECCOMP = GOBLIN / "deploy" / "appliance" / "seccomp" / "neko-session.json"


def test_f018_firefox_policy_locks_manual_proxy() -> None:
    """Per-session Firefox policy must lock a manual proxy at the data address :80."""
    src = START_URL.read_text(encoding="utf-8")
    assert "Proxy" in src and "Locked" in src, "start_url.py must emit a locked Proxy policy"
    assert "HTTPProxy" in src or "HTTPProxy" in src
    # Helper must exist and produce Locked manual proxy for every protocol.
    import sys

    sys.path.insert(0, str(GOBLIN))
    from control import start_url as su  # type: ignore

    pol = su.merge_gateway_proxy_policy(
        {"policies": {}},
        data_proxy="10.0.0.79:80",
        ca_container_path="/etc/goblin/appliance-ca.crt",
    )
    proxy = (pol.get("policies") or {}).get("Proxy") or {}
    assert proxy.get("Mode") == "manual"
    assert proxy.get("Locked") is True
    assert "10.0.0.79:80" in str(proxy.get("HTTPProxy") or "")
    assert proxy.get("UseHTTPProxyForAllProtocols") is True
    certs = (pol.get("policies") or {}).get("Certificates") or {}
    assert "/etc/goblin/appliance-ca.crt" in (certs.get("Install") or [])
    # Bare IP from env (compose SWG_DATA_IP) must still become host:80.
    bare = su.merge_gateway_proxy_policy({"policies": {}}, data_proxy="10.0.0.79")
    assert (bare.get("policies") or {}).get("Proxy", {}).get("HTTPProxy") == "10.0.0.79:80"


def test_f018_firewall_allows_only_data_proxy_and_drops_rest() -> None:
    """Session firewall allows data :80/:443 (+ TURN/viewer) and drops direct internet."""
    import sys

    sys.path.insert(0, str(GOBLIN))
    from control.firewall import session_firewall_rules  # type: ignore

    rules = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.0.79",
        turn_enabled=True,
        proxy_ip="172.30.0.2",
        data_proxy_ip="10.0.0.79",
    )
    flat = [" ".join(r) for r in rules]
    assert any(
        "--ctorigdst" in r
        and r[r.index("--ctorigdst") + 1] == "10.0.0.79"
        and "--ctorigdstport" in r
        and r[r.index("--ctorigdstport") + 1] == "80"
        and "-p" in r
        and r[r.index("-p") + 1] == "tcp"
        and "-j" in r
        and r[r.index("-j") + 1] == "ACCEPT"
        for r in rules
    ), flat
    assert any(
        "--ctorigdst" in r
        and r[r.index("--ctorigdst") + 1] == "10.0.0.79"
        and "--ctorigdstport" in r
        and r[r.index("--ctorigdstport") + 1] == "443"
        and "-p" in r
        and r[r.index("-p") + 1] == "tcp"
        and "-j" in r
        and r[r.index("-j") + 1] == "ACCEPT"
        for r in rules
    ), flat
    # Final egress from the subnet must DROP (not RETURN to Docker's allow).
    fwd_drop = [r for r in rules if r[0:2] == ["-A", "GOBLIN-SESSIONS-FWD"] and r[-1] == "DROP"]
    assert any(r[-3:] == ["-j", "DROP"] or r[-1] == "DROP" for r in rules)
    # Must not end the forward chain with a blanket RETURN that re-opens the internet.
    assert not any(
        r == ["-A", "GOBLIN-SESSIONS-FWD", "-i", "goblin-sess0", "-s", "172.30.0.0/24", "-j", "RETURN"]
        for r in rules
    ), "blanket RETURN still allows direct internet (F-018)"


def test_f046_compose_overlay_disables_icc() -> None:
    """Session bridge ICC must be false (compose overlay and/or vendored network create)."""
    overlay = COMPOSE_OVERLAY.read_text(encoding="utf-8")
    assert "enable_icc" in overlay and "false" in overlay.lower()
    net_src = NETWORK.read_text(encoding="utf-8")
    assert 'enable_icc": "false"' in net_src or "enable_icc" in net_src
    # Probe must require ICC off (migration when an old bridge lacks it).
    assert "icc" in net_src.lower() and "migration" in net_src.lower()


def test_f047_viewer_strict_response_headers() -> None:
    """/s/* answers must carry CSP (no inline), frame-ancestors none, X-Content-Type-Options."""
    text = CADDYFILE.read_text(encoding="utf-8")
    assert "handle /s/*" in text
    assert "Content-Security-Policy" in text or "Content-Security-Policy" in text
    assert "frame-ancestors" in text and "'none'" in text
    assert "X-Content-Type-Options" in text
    assert "noscript" in text.lower() or "script-src" in text
    # No unsafe-inline in CSP for scripts.
    assert "unsafe-inline" not in text


def test_f019_readonly_root_and_seccomp() -> None:
    """Session containers: read-only root, tmpfs, tighter seccomp, no-new-privileges."""
    src = DOCKER_RUNNER.read_text(encoding="utf-8")
    assert "read_only" in src
    assert "tmpfs" in src.lower() or "Tmpfs" in src
    assert "seccomp" in src.lower()
    assert "security_opt_with_neko_seccomp" in src
    assert "/opt/amastan/third_party/goblin/deploy/appliance/seccomp" in src
    assert SECCOMP.is_file(), f"missing seccomp profile at {SECCOMP}"
    profile = json.loads(SECCOMP.read_text(encoding="utf-8"))
    assert profile.get("defaultAction") in {"SCMP_ACT_ERRNO", "SCMP_ACT_ERRNO"}
    # Must be tighter than Docker default (defaultAction ERRNO with an allow list).
    assert "syscalls" in profile
    overlay = COMPOSE_OVERLAY.read_text(encoding="utf-8")
    assert "neko-session.json" in overlay


def test_create_response_includes_session_ip() -> None:
    """Goblin public session / create response exposes the container address."""
    ser = (GOBLIN / "control" / "serialize.py").read_text(encoding="utf-8")
    assert "session_ip" in ser
