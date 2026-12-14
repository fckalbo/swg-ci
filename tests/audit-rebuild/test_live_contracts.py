"""Focused live contracts for AI-SWG lab appliance (audit rebuild)."""

from __future__ import annotations

import time
import uuid

import httpx
import pytest

pytestmark = pytest.mark.live


def test_health_ok(sidecar_url):
    r = httpx.get(f"{sidecar_url}/health", timeout=10.0)
    assert r.status_code == 200
    body = r.json()
    assert body.get("status") == "ok"


def test_admin_requires_auth(sidecar_url):
    r = httpx.get(f"{sidecar_url}/admin/blocklist", timeout=10.0)
    assert r.status_code == 401


def test_auditor_rbac(sidecar_url, auditor_jwt):
    headers = {"Authorization": f"Bearer {auditor_jwt}"}
    r = httpx.get(f"{sidecar_url}/admin/blocklist", headers=headers, timeout=15.0)
    assert r.status_code == 200
    r2 = httpx.post(
        f"{sidecar_url}/admin/blocklist/add",
        headers={**headers, "Content-Type": "application/json"},
        json={"domain": f"rbac-{uuid.uuid4().hex}.example", "reason": "audit"},
        timeout=15.0,
    )
    assert r2.status_code == 403


def test_classify_whitelist(sidecar_url, classify_jwt):
    r = httpx.post(
        f"{sidecar_url}/classify",
        headers={
            "Authorization": f"Bearer {classify_jwt}",
            "Content-Type": "application/json",
        },
        json={"url": "http://example.com/", "tenant_id": "global"},
        timeout=15.0,
    )
    assert r.status_code == 200
    assert r.json().get("verdict") == "allow"


def test_proxy_allow_example(proxy_url):
    r = httpx.get(
        "http://example.com/",
        proxy=proxy_url,
        timeout=20.0,
        follow_redirects=True,
    )
    assert r.status_code == 200


def test_blocklist_enforced_then_removed(sidecar_url, proxy_url, admin_jwt):
    domain = f"audit-rebuild-{uuid.uuid4().hex[:10]}.example"
    headers = {
        "Authorization": f"Bearer {admin_jwt}",
        "Content-Type": "application/json",
    }
    add = httpx.post(
        f"{sidecar_url}/admin/blocklist/add",
        headers=headers,
        json={"domain": domain, "reason": "audit-rebuild", "category": "test"},
        timeout=20.0,
    )
    assert add.status_code == 200, add.text
    try:
        # edge propagation
        blocked = None
        for _ in range(10):
            time.sleep(0.5)
            br = httpx.get(
                f"http://{domain}/",
                proxy=proxy_url,
                timeout=20.0,
                follow_redirects=False,
            )
            if br.status_code == 403:
                blocked = br
                break
        assert blocked is not None, "expected 403 from proxy for blocked domain"
        assert "text/html" in blocked.headers.get("content-type", "")
        assert "blocked" in blocked.text.lower()
    finally:
        rem = httpx.post(
            f"{sidecar_url}/admin/blocklist/remove",
            headers=headers,
            json={"domain": domain},
            timeout=20.0,
        )
        assert rem.status_code == 200, rem.text
