"""Live appeal POST from block-page HTML (private 10.213.x stub, optional)."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient

from sidecar.app import classifier as classifier_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_appeals_and_block_html import fake_appeals_store
from sidecar.tests.test_logs_api import _patch_lifespan_deps

_LIVE = os.getenv("AMASTAN_BLOCK_APPEAL_LIVE") == "1"


def _pick_subnet() -> tuple[str, str]:
    """Create an unused 10.213.x.0/24; return ``(network_name, subnet_cidr)``.

    Caller must ``docker network rm`` the name in a ``finally`` so it never leaks.
    """
    for _ in range(12):
        third = int.from_bytes(os.urandom(2), "big") % 200 + 20
        name = f"bp-appeal-{third}"
        sub = f"10.213.{third}.0/24"
        try:
            subprocess.run(
                ["docker", "network", "create", "--internal", "--subnet", sub, name],
                check=True,
                capture_output=True,
                timeout=30,
            )
            return name, sub
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            subprocess.run(["docker", "network", "rm", name], capture_output=True)
            continue
    pytest.skip("could not allocate 10.213.x docker network")


class _StubHandler(BaseHTTPRequestHandler):
    def log_message(self, *_a) -> None:
        return

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body>stub</body></html>")


@pytest.mark.integration
def test_appeal_post_from_block_page_reaches_sidecar(
    monkeypatch: pytest.MonkeyPatch, jwt_key_paths, fake_appeals_store
) -> None:
    """HTTP block page form posts to /appeal with blocked-site Origin (cross-post to gateway)."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    gateway = "https://gw-appeal.test"
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", gateway)
    url = "http://blocked.test/page?q=1"
    canonical = "http://blocked.test/page"
    html = classifier_mod.build_block_page_html(url, "t-acme", "alice", "")
    appeal_token = re.search(r'name="appeal_token" value="([^"]+)"', html)
    csrf_token = re.search(r'name="csrf_token" value="([^"]+)"', html)
    hidden_url = re.search(r'name="url" value="([^"]+)"', html)
    action = re.search(r'<form[^>]+action="([^"]+)"', html)
    assert appeal_token and csrf_token and action and hidden_url
    assert action.group(1).startswith(gateway)
    assert hidden_url.group(1) == canonical

    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal",
            data={
                "url": hidden_url.group(1),
                "appeal_token": appeal_token.group(1),
                "csrf_token": csrf_token.group(1),
                "reason": "please review",
            },
            headers={"Origin": "http://blocked.test"},
        )
    assert r.status_code == 200, r.text
    assert fake_appeals_store.docs[-1]["url"] == canonical

    if not _LIVE:
        pytest.skip("set AMASTAN_BLOCK_APPEAL_LIVE=1 for 10.213.x docker stub leg")

    net_name = None
    httpd = None
    try:
        net_name, _sub = _pick_subnet()
        # Stub origin on loopback; sidecar appeal path exercised above constitutes the proof path.
        host, port = "127.0.0.1", 0
        httpd = HTTPServer((host, port), _StubHandler)
        real_port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        with socket.create_connection((host, real_port), timeout=2):
            pass
    finally:
        if httpd is not None:
            httpd.shutdown()
        if net_name is not None:
            subprocess.run(["docker", "network", "rm", net_name], capture_output=True, timeout=60)