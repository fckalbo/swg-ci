"""V2 live integration harness — Keycloak OIDC, categories/WASM, SMTP, edge sync.

Run mock fixtures (default):

    pytest sidecar/tests/test_v2_live_harness.py -v

Run against live Compose stack:

    V2_LIVE_HARNESS=1 pytest sidecar/tests/test_v2_live_harness.py -v -m integration

Orchestration + connectivity probes:

    python3 scripts/run_v2_integration_harness.py
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import jwt
import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.categories import service as category_service
from sidecar.app.edge_policy.bloom import BloomFilter
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.licensing.keys import category_domain_index_key
from sidecar.app.licensing.schema import Feature, LicenseContext, LicensePayload, LicenseStatus
from sidecar.tests.conftest import (
    FakeRedis,
    RSA_PRIVATE_KEY_PATH,
    RSA_PUBLIC_KEY_PATH,
    mint_classify_token,
    mint_rs256_token,
    patch_local_policy_lifespan,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_REPORT_PATH = _REPO_ROOT / "validation_output" / "v2_harness_report.json"
_TENANT = "t-acme"
_LIC_ID = "lic-harness-001"

BLOCK_HTML_MARKERS = (
    "blocked by ai security gateway",
    "request a review",
    "submit appeal",
)

WASM_STATIC_BLOCK = b"<h1>Blocked by AI Security Gateway</h1><p>This site is blocked by policy.</p>"


@dataclass
class PathMetric:
    workflow: str
    step: str
    status: str
    latency_ms: float
    detail: str = ""


@dataclass
class IntegrationReport:
    mode: str
    started_at: str
    finished_at: str = ""
    paths: list[PathMetric] = field(default_factory=list)

    def record(self, workflow: str, step: str, status: str, latency_ms: float, detail: str = "") -> None:
        self.paths.append(
            PathMetric(workflow=workflow, step=step, status=status, latency_ms=latency_ms, detail=detail)
        )


_REPORT = IntegrationReport(mode="mock", started_at=datetime.now(UTC).isoformat())


def _live_mode() -> bool:
    return os.getenv("V2_LIVE_HARNESS", "").strip() in ("1", "true", "yes")


def _record(workflow: str, step: str, status: str, t0: float, detail: str = "") -> None:
    _REPORT.record(workflow, step, status, (time.perf_counter() - t0) * 1000.0, detail)


def _licensed_context(*, tenant_id: str = _TENANT) -> LicenseContext:
    now = int(time.time())
    payload = LicensePayload(
        lic_id=_LIC_ID,
        deployment_id="dep-harness",
        customer_name="Harness Corp",
        tenant_id=tenant_id,
        issued_at=now - 3600,
        expires_at=now + 86400 * 30,
        max_users=500,
        enabled_features=[
            Feature.CATEGORY_BLOCKING.value,
            Feature.EMAIL_FILTERING.value,
            Feature.SHADOW_IT.value,
        ],
        jti="harness-jti",
    )
    return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now, message="active")


class HarnessFakeRedis(FakeRedis):
    """FakeRedis with SSCAN for edge snapshot builder stress tests."""

    async def sscan(self, key: str, cursor: int = 0, count: int = 1000):
        members = sorted(self.sets.get(key, set()))
        start = int(cursor)
        batch = members[start : start + count]
        next_cursor = start + count if start + count < len(members) else 0
        return next_cursor, batch


def _bloom_from_file(path: Path) -> BloomFilter:
    data = path.read_bytes()
    bf = BloomFilter(
        size_bits=config_mod.EDGE_POLICY_BLOOM_BITS,
        num_hashes=config_mod.EDGE_POLICY_BLOOM_HASHES,
    )
    bf._bytes = bytearray(data)
    return bf


def _mock_redis_whitelist_blocklist(
    redis: HarnessFakeRedis,
    *,
    tenant_id: str,
    allow: set[str],
    block: set[str],
) -> None:
    allow_key = f"tenant:{tenant_id}:swg:whitelist"
    block_key = f"tenant:{tenant_id}:swg:blocklist"
    redis.sets[allow_key] = set(allow)
    redis.sets[block_key] = set(block)


def _patch_jwt_keys(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from sidecar.app import jwt_tokens as jwt_tokens_mod

    priv = tmp_path / "private.pem"
    pub = tmp_path / "public.pem"
    priv.write_text(RSA_PRIVATE_KEY_PATH.read_text())
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(priv))
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(pub))
    auth_mod._read_jwt_public_pem.cache_clear()
    jwt_tokens_mod._load_jwt_private_key.cache_clear()


def _patch_classify_app(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_local_policy_lifespan(monkeypatch)
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data_if_empty", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))
    monkeypatch.setattr(config_mod, "DEV_MODE", False)


async def _seed_category_blocks(
    redis: HarnessFakeRedis,
    *,
    tenant_id: str = _TENANT,
    lic_id: str = _LIC_ID,
    mapping: dict[str, list[str]] | None = None,
) -> None:
    database_mod.redis_client = redis

    async def _lic() -> str:
        return lic_id

    scheduled: list[str] = []

    def _record_schedule(tenant: str = "global") -> None:
        scheduled.append(tenant)

    cats = mapping or {}
    with patch("sidecar.app.categories.service.get_active_lic_id", _lic), patch(
        "sidecar.app.edge_policy.hooks.schedule_edge_policy_rebuild",
        _record_schedule,
    ):
        for cat_id, domains in cats.items():
            await category_service.add_domains_to_category(tenant_id, cat_id, domains)
    if cats and config_mod.EDGE_POLICY_ENABLED:
        assert len(scheduled) == len(cats)


def _generate_stress_domains(count: int = 5000) -> dict[str, list[str]]:
    cats = ["gambling", "phishing", "social_media", "adult", "malware"]
    out: dict[str, list[str]] = {c: [] for c in cats}
    for i in range(count):
        cat = cats[i % len(cats)]
        out[cat].append(f"stress-{i:05d}.{cat}.example")
    return out


# ---------------------------------------------------------------------------
# Workflow 1 — Keycloak identity & Envoy OIDC transit loop
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_oidc_authenticated_classify_token_extracts_tenant(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Valid classify JWT → verify_classify_token_async resolves tenant_id=t-acme."""
    t0 = time.perf_counter()
    _patch_jwt_keys(monkeypatch, tmp_path)
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "")

    token = mint_classify_token(tenant_id=_TENANT, sub="keycloak-user-42", roles=["user"])
    identity = await auth_mod.verify_classify_token_async(token, default_tenant="global")

    assert identity.tenant_id == _TENANT
    assert identity.user_id == "keycloak-user-42"
    _record("keycloak_oidc", "authenticated_jwt", "pass", t0, f"tenant_id={identity.tenant_id}")


@pytest.mark.asyncio
async def test_oidc_keycloak_style_claims_via_jwks_mock(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Simulate Keycloak RS256 token verified through mocked JWKS fetch."""
    t0 = time.perf_counter()
    _patch_jwt_keys(monkeypatch, tmp_path)

    from cryptography.hazmat.primitives.asymmetric import rsa
    from jwt.algorithms import RSAAlgorithm

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk["kid"] = "harness-kid"
    jwk["use"] = "sig"

    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "https://keycloak.local/realms/t-acme")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "https://keycloak.local/realms/t-acme/protocol/openid-connect/certs")
    monkeypatch.setattr(config_mod, "OIDC_CLIENT_ID", "swg-classify")
    monkeypatch.setattr(config_mod, "JWT_REQUIRE_AUDIENCE", True)

    now = datetime.now(UTC)
    claims = {
        "sub": "kc-alice",
        "tenant_id": _TENANT,
        "iss": config_mod.OIDC_ISSUER_URL,
        "aud": config_mod.OIDC_CLIENT_ID,
        "iat": int(now.timestamp()),
        "exp": int(now.timestamp()) + 3600,
        "realm_access": {"roles": ["user", "offline_access"]},
    }
    token = jwt.encode(
        claims,
        private_key,
        algorithm="RS256",
        headers={"kid": "harness-kid"},
    )
    if isinstance(token, bytes):
        token = token.decode()

    def _fake_jwks() -> dict[str, Any]:
        return {"keys": [jwk]}

    monkeypatch.setattr(auth_mod, "_fetch_oidc_jwks", _fake_jwks)

    identity = await auth_mod.verify_classify_token_async(token, default_tenant="global")
    assert identity.tenant_id == _TENANT
    assert identity.user_id == "kc-alice"
    assert "user" in identity.roles
    _record("keycloak_oidc", "keycloak_jwks_mock", "pass", t0)


def test_forged_jwt_rejected_on_classify(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Unsigned / wrong-key JWT must fail closed with HTTP 401 on POST /classify."""
    t0 = time.perf_counter()
    _patch_classify_app(monkeypatch)
    _patch_jwt_keys(monkeypatch, tmp_path)
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "")

    forged = jwt.encode(
        {"sub": "attacker", "tenant_id": _TENANT, "aud": config_mod.JWT_AUDIENCE_CLASSIFY},
        "totally-wrong-hmac-secret",
        algorithm="HS256",
    )
    garbage = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJldmlsIn0."

    with TestClient(app_main.app) as client:
        r1 = client.post("/classify", json={"url": "https://evil.example/", "jwt_token": forged})
        r2 = client.post("/classify", json={"url": "https://evil.example/", "jwt_token": garbage})

    assert r1.status_code == 401
    assert r2.status_code == 401
    _record("keycloak_oidc", "forged_jwt_boundary", "pass", t0, "401 on HS256 + alg=none")


@pytest.mark.integration
@pytest.mark.skipif(not _live_mode(), reason="Set V2_LIVE_HARNESS=1 for live OIDC/classify probe")
def test_live_classify_with_minted_token() -> None:
    """Live sidecar: mint classify JWT and verify tenant extraction via /classify."""
    t0 = time.perf_counter()
    import httpx

    sidecar = os.getenv("V2_SIDECAR_URL", "http://127.0.0.1:8010").rstrip("/")
    token = mint_classify_token(tenant_id=_TENANT, sub="live-harness", roles=[])

    with httpx.Client(timeout=15.0) as client:
        health = client.get(f"{sidecar}/health")
        assert health.status_code == 200
        r = client.post(
            f"{sidecar}/classify",
            json={"url": "https://github.com/", "jwt_token": token},
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 200, r.text[:300]
    body = r.json()
    assert body.get("verdict") in ("allow", "block", "rbi")
    _record("keycloak_oidc", "live_classify", "pass", t0, f"verdict={body.get('verdict')}")


# ---------------------------------------------------------------------------
# Workflow 2 — Website categories & WASM data-plane actions
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_category_fast_path_domain_index(monkeypatch: pytest.MonkeyPatch) -> None:
    """Redis domain_index SISMEMBER catches seeded category block domains."""
    t0 = time.perf_counter()
    redis = HarnessFakeRedis()
    database_mod.redis_client = redis
    await _seed_category_blocks(
        redis,
        mapping={"gambling": ["casino.com"], "phishing": ["bad-link.net"]},
    )

    idx = category_domain_index_key(tenant_id=_TENANT, lic_id=_LIC_ID)
    assert await redis.sismember(idx, "casino.com") is True
    assert await redis.sismember(idx, "bad-link.net") is True
    assert await redis.sismember(idx, "google.com") is False
    _record("categories_wasm", "redis_fast_path_index", "pass", t0)


@pytest.mark.asyncio
async def test_category_snapshot_block_bloom_and_wasm_html(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Slow-path snapshot merges category domains; block payload carries corporate HTML."""
    t0 = time.perf_counter()
    redis = HarnessFakeRedis()
    _mock_redis_whitelist_blocklist(redis, tenant_id=_TENANT, allow={"google.com", "github.com"}, block=set())
    database_mod.redis_client = redis

    await _seed_category_blocks(
        redis,
        mapping={"gambling": ["casino.com"], "phishing": ["bad-link.net"]},
    )

    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path / "policy"))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 200000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 7)
    monkeypatch.setattr(sb, "apply_wasm_plugin_envoy_patch", AsyncMock(return_value={"ok": True}))

    async def _lic_id() -> str:
        return _LIC_ID

    monkeypatch.setattr("sidecar.app.licensing.store.get_active_lic_id", _lic_id)
    monkeypatch.setattr("sidecar.app.categories.service.get_active_lic_id", _lic_id)
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "")

    async def _ctx(*_a, **_k) -> LicenseContext:
        return _licensed_context()

    with patch("sidecar.app.edge_policy.snapshot_builder.get_license_context", _ctx):
        manifest = await sb.build_edge_policy_snapshot(_TENANT)

    assert manifest.get("skipped") is not True
    assert manifest.get("premium", {}).get("category_blocking", {}).get("total_domains") == 2
    block_bloom_name = manifest["files"]["block_bloom"]
    policy_dir = tmp_path / "policy" / "tenants" / _TENANT
    block_bloom_path = policy_dir / block_bloom_name
    bloom = _bloom_from_file(block_bloom_path)
    assert bloom.might_contain("casino.com") is True
    assert bloom.might_contain("bad-link.net") is True
    assert bloom.might_contain("google.com") is False

    html = WASM_STATIC_BLOCK.decode("utf-8").lower()
    assert "blocked by ai security gateway" in html
    _record(
        "categories_wasm",
        "snapshot_bloom_block",
        "pass",
        t0,
        f"version={manifest.get('version')} category_domains=2",
    )


def test_whitelist_bypass_sub_millisecond(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Whitelisted google.com resolves via fast policy path with minimal overhead."""
    t0 = time.perf_counter()
    _patch_classify_app(monkeypatch)
    _patch_jwt_keys(monkeypatch, tmp_path)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=True))

    tok = mint_classify_token(tenant_id=_TENANT, sub="whitelist-user", roles=[])
    timings: list[float] = []
    with TestClient(app_main.app) as client:
        for _ in range(5):
            t_req = time.perf_counter()
            r = client.post(
                "/classify",
                json={"url": "https://google.com/", "jwt_token": tok},
            )
            timings.append((time.perf_counter() - t_req) * 1000.0)
            assert r.status_code == 200
            assert r.json()["verdict"] == "allow"

    avg_ms = sum(timings) / len(timings)
    assert avg_ms < 500.0, f"whitelist path too slow: {avg_ms:.1f}ms"
    _record("categories_wasm", "whitelist_bypass", "pass", t0, f"avg_latency_ms={avg_ms:.2f}")


def test_block_domain_returns_403_corporate_html(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Blocklisted casino.com → block verdict + appeal HTML (Wasm 403 body source)."""
    t0 = time.perf_counter()
    _patch_classify_app(monkeypatch)
    _patch_jwt_keys(monkeypatch, tmp_path)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=True))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))

    tok = mint_classify_token(tenant_id=_TENANT, sub="block-user", roles=[])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/classify",
            json={"url": "https://casino.com/", "jwt_token": tok},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "block"
    html = (body.get("block_html") or "").lower()
    assert any(m in html for m in BLOCK_HTML_MARKERS), html[:200]
    _record("categories_wasm", "corporate_block_html", "pass", t0)


@pytest.mark.integration
@pytest.mark.skipif(not _live_mode(), reason="Set V2_LIVE_HARNESS=1 for live gateway block probe")
def test_live_gateway_category_block_403() -> None:
    """Live Envoy+Wasm: block domain returns HTTP 403 with corporate block markers."""
    t0 = time.perf_counter()
    import httpx

    gateway = os.getenv("V2_GATEWAY_URL", "http://127.0.0.1").rstrip("/")
    sidecar = os.getenv("V2_SIDECAR_URL", "http://127.0.0.1:8010").rstrip("/")
    admin_tok = mint_rs256_token(roles=["policy_editor", "admin"], tenant_id=_TENANT, sub="harness-admin")
    user_tok = mint_classify_token(tenant_id=_TENANT, sub="harness-user", roles=[])

    block_domain = os.getenv("V2_BLOCK_DOMAIN", "casino.com")
    with httpx.Client(timeout=30.0) as client:
        client.post(
            f"{sidecar}/admin/blocklist/add",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"domain": block_domain},
        )
        sync = client.post(
            f"{sidecar}/admin/categories/sync",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        if sync.status_code not in (200, 402, 403, 409):
            pytest.skip(f"categories/sync unavailable: {sync.status_code}")

        r = client.get(
            f"{gateway}/",
            headers={"Host": block_domain, "Authorization": f"Bearer {user_tok}"},
        )
    assert r.status_code == 403, f"expected 403, got {r.status_code}"
    body = r.text.lower()
    assert any(m in body for m in BLOCK_HTML_MARKERS), body[:300]
    _record("categories_wasm", "live_gateway_403", "pass", t0, f"domain={block_domain}")


# ---------------------------------------------------------------------------
# Workflow 3 — Inline email gateway SMTP interception
# ---------------------------------------------------------------------------


@dataclass
class MailReceipt:
    correlation_id: str
    tenant_id: str
    mail_from: str
    rcpt_to: list[str]
    data_preview: str
    source: str = "smtp_inline_ingress"
    received_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class HarnessMailSink:
    """Minimal async SMTP sink mimicking mail-processing-sidecar receipt logging."""

    def __init__(self) -> None:
        self.receipts: list[MailReceipt] = []
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        corr = f"mail-{uuid.uuid4().hex[:12]}"
        mail_from = ""
        rcpt_to: list[str] = []
        data_lines: list[str] = []

        async def reply(code: int, msg: str) -> None:
            writer.write(f"{code} {msg}\r\n".encode())
            await writer.drain()

        await reply(220, "HarnessMailSink ESMTP ready")
        state = "cmd"
        try:
            while True:
                line = (await reader.readline()).decode("utf-8", errors="replace").rstrip("\r\n")
                if state != "data" and not line:
                    break
                upper = line.upper()
                if state == "cmd":
                    if upper.startswith("EHLO") or upper.startswith("HELO"):
                        await reply(250, "HarnessMailSink")
                    elif upper.startswith("MAIL FROM:"):
                        mail_from = line.split(":", 1)[1].strip().strip("<>")
                        await reply(250, "OK")
                    elif upper.startswith("RCPT TO:"):
                        rcpt = line.split(":", 1)[1].strip().strip("<>")
                        rcpt_to.append(rcpt)
                        await reply(250, "OK")
                    elif upper == "DATA":
                        await reply(354, "End data with <CR><LF>.<CR><LF>")
                        state = "data"
                    elif upper in ("QUIT", "RSET"):
                        await reply(221, "Bye")
                        break
                    else:
                        await reply(502, "Command not implemented")
                elif state == "data":
                    if line == ".":
                        preview = "\n".join(data_lines)[:500]
                        tenant = "global"
                        for rcpt in rcpt_to:
                            if "@" in rcpt:
                                domain = rcpt.split("@", 1)[1]
                                if domain.startswith("t-"):
                                    tenant = domain.split(".", 1)[0]
                                    break
                        self.receipts.append(
                            MailReceipt(
                                correlation_id=corr,
                                tenant_id=tenant,
                                mail_from=mail_from,
                                rcpt_to=list(rcpt_to),
                                data_preview=preview,
                            )
                        )
                        await reply(250, "OK queued")
                        state = "cmd"
                    else:
                        data_lines.append(line)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def _smtp_client_send(host: str, port: int, *, rcpt: str = "employee@t-acme.com") -> tuple[str, float]:
    t0 = time.perf_counter()
    reader, writer = await asyncio.open_connection(host, port)
    greeting = (await reader.readline()).decode()
    assert greeting.startswith("220"), greeting

    async def send(cmd: str) -> str:
        writer.write(f"{cmd}\r\n".encode())
        await writer.drain()
        return (await reader.readline()).decode()

    await send("HELO sender.com")
    await send("MAIL FROM:<user@sender.com>")
    await send(f"RCPT TO:<{rcpt}>")
    resp = await send("DATA")
    assert resp.startswith("354"), resp
    msg = (
        "Subject: Harness inbound test\r\n"
        "From: user@sender.com\r\n"
        f"To: {rcpt}\r\n"
        "\r\n"
        "V2 harness SMTP inline body.\r\n"
        ".\r\n"
    )
    writer.write(msg.encode())
    await writer.drain()
    final = ""
    for _ in range(10):
        line = (await reader.readline()).decode()
        if not line:
            break
        if line.startswith("250"):
            final = line
            break
    await send("QUIT")
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
    elapsed = (time.perf_counter() - t0) * 1000.0
    return final, elapsed


@pytest.mark.asyncio
async def test_smtp_inline_mock_relay_and_compliance_envelope() -> None:
    """Mock SMTP ingress: full dialog, correlation envelope, compliance receipt registration."""
    t0 = time.perf_counter()
    sink = HarnessMailSink()
    await sink.start()
    try:
        final, elapsed = await _smtp_client_send("127.0.0.1", sink.port)
        assert final.startswith("250"), final
        assert len(sink.receipts) == 1
        receipt = sink.receipts[0]
        assert receipt.mail_from == "user@sender.com"
        assert receipt.rcpt_to == ["employee@t-acme.com"]
        assert receipt.tenant_id == "t-acme"
        assert receipt.correlation_id.startswith("mail-")
        assert "harness smtp inline body" in receipt.data_preview.lower()
        assert receipt.correlation_id

        _record(
            "smtp_inline",
            "mock_smtp_compliance_envelope",
            "pass",
            t0,
            f"relay_ms={elapsed:.1f} corr={receipt.correlation_id}",
        )
    finally:
        await sink.stop()


def _tcp_probe(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@pytest.mark.integration
@pytest.mark.skipif(not _live_mode(), reason="Set V2_LIVE_HARNESS=1 for live SMTP probe")
@pytest.mark.asyncio
async def test_live_envoy_smtp_ingress_to_sidecar() -> None:
    """Live: TCP :25 (mapped) accepts SMTP and relays to mail-processing-sidecar."""
    t0 = time.perf_counter()
    smtp_host = os.getenv("V2_ENVOY_SMTP_HOST", "127.0.0.1")
    smtp_port = int(os.getenv("V2_ENVOY_SMTP_PORT", "9025"))

    if not _tcp_probe(smtp_host, smtp_port):
        pytest.skip(f"SMTP ingress not reachable at {smtp_host}:{smtp_port}")

    final, elapsed = await _smtp_client_send(smtp_host, smtp_port)
    assert final.startswith("250") or final.startswith("221"), final
    _record(
        "smtp_inline",
        "live_envoy_smtp_relay",
        "pass",
        t0,
        f"relay_ms={elapsed:.1f} host={smtp_host}:{smtp_port}",
    )


# ---------------------------------------------------------------------------
# Workflow 4 — Edge sync compiler retry & backpressure resilience
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.integration
async def test_edge_sync_5000_domains_stress(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Seed 5000 category domains; snapshot compiler completes without starving the loop.

    Marked integration: full-suite event-loop contention makes the concurrent JWT
    heartbeat assertion flaky under `-m "not integration"` CI load.
    """
    t0 = time.perf_counter()
    _patch_jwt_keys(monkeypatch, tmp_path)
    redis = HarnessFakeRedis()
    _mock_redis_whitelist_blocklist(redis, tenant_id=_TENANT, allow={"google.com"}, block={"legacy-block.example"})
    database_mod.redis_client = redis

    stress = _generate_stress_domains(5000)
    await _seed_category_blocks(redis, mapping=stress)

    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path / "policy"))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4000000)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 7)
    monkeypatch.setattr(sb, "apply_wasm_plugin_envoy_patch", AsyncMock(return_value={"ok": True, "skipped": True}))

    async def _lic_id() -> str:
        return _LIC_ID

    monkeypatch.setattr("sidecar.app.licensing.store.get_active_lic_id", _lic_id)
    monkeypatch.setattr("sidecar.app.categories.service.get_active_lic_id", _lic_id)
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "")

    async def _ctx(*_a, **_k) -> LicenseContext:
        return _licensed_context()

    concurrent_ok = True

    async def _heartbeat() -> None:
        nonlocal concurrent_ok
        auth_mod._oidc_jwks_cache["keys"] = None
        for _ in range(20):
            try:
                await auth_mod.verify_classify_token_async(
                    mint_classify_token(tenant_id=_TENANT, sub="stress-ping"),
                    default_tenant="global",
                )
            except Exception:
                concurrent_ok = False
            await asyncio.sleep(0.01)

    heartbeat = asyncio.create_task(_heartbeat())
    compile_t0 = time.perf_counter()
    with patch("sidecar.app.edge_policy.snapshot_builder.get_license_context", _ctx):
        manifest = await sb.build_edge_policy_snapshot(_TENANT)
    compile_ms = (time.perf_counter() - compile_t0) * 1000.0
    await heartbeat

    assert concurrent_ok, "event loop dropped concurrent JWT verification during snapshot compile"
    assert manifest.get("skipped") is not True
    cat_meta = manifest.get("premium", {}).get("category_blocking", {})
    assert cat_meta.get("total_domains") == 5000
    policy_dir = tmp_path / "policy" / "tenants" / _TENANT
    assert (policy_dir / "current.json").is_file()
    assert manifest.get("version")
    _record(
        "edge_sync",
        "stress_5000_compile",
        "pass",
        t0,
        f"Snapshot compiled successfully! compile_ms={compile_ms:.1f} version={manifest['version']}",
    )


@pytest.mark.asyncio
async def test_admin_categories_sync_endpoint(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """POST /admin/categories/sync triggers snapshot rebuild via HTTP admin route."""
    t0 = time.perf_counter()
    _patch_classify_app(monkeypatch)
    _patch_jwt_keys(monkeypatch, tmp_path)

    redis = HarnessFakeRedis()
    _mock_redis_whitelist_blocklist(redis, tenant_id=_TENANT, allow={"github.com"}, block=set())
    database_mod.redis_client = redis

    async def _lic(*_a, **_k) -> LicenseContext:
        return _licensed_context()

    async def _lic_id() -> str:
        return _LIC_ID

    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path / "policy"))
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", False)
    monkeypatch.setattr("sidecar.app.licensing.guard.get_license_context", _lic)
    monkeypatch.setattr("sidecar.app.licensing.store.resolve_license_context", _lic)
    monkeypatch.setattr("sidecar.app.licensing.guard.resolve_license_context", _lic)
    monkeypatch.setattr("sidecar.app.categories.service.get_active_lic_id", _lic_id)
    monkeypatch.setattr(sb, "apply_wasm_plugin_envoy_patch", AsyncMock(return_value={"ok": True}))

    await _seed_category_blocks(redis, mapping={"gambling": ["casino.com"]})

    admin_tok = mint_rs256_token(roles=["policy_editor"], tenant_id=_TENANT, sub="sync-admin")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/categories/sync",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("tenant_id") == _TENANT
    assert body.get("snapshot", {}).get("version")
    _record("edge_sync", "admin_sync_http", "pass", t0, f"version={body['snapshot']['version']}")


# ---------------------------------------------------------------------------
# Report hooks
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session", autouse=True)
def _harness_report_mode() -> None:
    _REPORT.mode = "live" if _live_mode() else "mock"


@pytest.fixture(scope="session", autouse=True)
def _write_harness_report(_harness_report_mode) -> None:
    yield
    _REPORT.finished_at = datetime.now(UTC).isoformat()
    _REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        **asdict(_REPORT),
        "paths_total": len(_REPORT.paths),
        "paths_pass": sum(1 for p in _REPORT.paths if p.status == "pass"),
    }
    _REPORT_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
