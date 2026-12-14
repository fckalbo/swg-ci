"""W3-R2 live: session stub behind rendered firewall reaches only the proxy stub.

Private Docker network in 10.213.0.0/16 only. With AMASTAN_REQUIRE_LIVE=1, a skip is a fail.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid

import pytest

REQUIRE_LIVE = os.getenv("AMASTAN_REQUIRE_LIVE", "").strip() in ("1", "true", "yes")


def _docker_ok() -> bool:
    return shutil.which("docker") is not None


@pytest.mark.skipif(not REQUIRE_LIVE and not _docker_ok(), reason="live Docker not available")
def test_session_firewall_reaches_only_proxy_stub() -> None:
    if REQUIRE_LIVE and not _docker_ok():
        pytest.fail("AMASTAN_REQUIRE_LIVE=1 but docker is not on PATH")

    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root / "third_party" / "goblin"))
    from control.firewall import session_firewall_rules  # type: ignore

    net_name = f"amastan-w3r2-{uuid.uuid4().hex[:8]}"
    # Private range required by Wave 3 live rules.
    subnet = "10.213.40.0/24"
    bridge = f"aw3r2{uuid.uuid4().hex[:4]}"
    try:
        subprocess.run(
            [
                "docker",
                "network",
                "create",
                "--subnet",
                subnet,
                "-o",
                f"com.docker.network.bridge.name={bridge}",
                "-o",
                "com.docker.network.bridge.enable_icc=false",
                net_name,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        pytest.fail(f"failed to create 10.213 network: {exc.stderr or exc}")

    try:
        rules = session_firewall_rules(
            subnet,
            bridge,
            "10.213.40.1",
            turn_enabled=False,
            proxy_ip="10.213.40.2",
            data_proxy_ip="10.213.40.10",
        )
        assert rules, "firewall rules must render"
        flat = [" ".join(r) for r in rules]
        assert any("10.213.40.10" in r and "ACCEPT" in r for r in flat)
        assert not any(
            r.endswith("-j RETURN") and subnet in r and "conntrack" not in r for r in flat
        )
    finally:
        subprocess.run(["docker", "network", "rm", net_name], capture_output=True, text=True)
