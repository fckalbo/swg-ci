"""W4-H: support bundle must never contain planted secret values."""

from __future__ import annotations

import base64
import io
import json
import tarfile
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.integrations import support_bundle as bundle_mod
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

# Unique planted payloads — none may appear in any tar member.
_NESTED_PASSWORD = "nested-json-password-planted-w4h-9f3a"
_NESTED_TOKEN = "nested-json-token-planted-w4h-xyz99"
_REDIS_PASS = "PlantedRedisEmptyUserPass99"
_RAW_B64_SECRET = "PlantedRawBase64BlobSecretW4H!!"
_RAW_B64 = base64.b64encode(_RAW_B64_SECRET.encode()).decode()
_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwbGFudGVkIn0.planted_sig_w4h"
_PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIPlantedPrivateKeyMaterialW4H==\n-----END RSA PRIVATE KEY-----"

PLANTED_SECRETS = (
    "PLANTED_BUNDLE_SECRET_value_9f3a",
    "sk-planted-support-bundle-key-001",
    "password=PlantedBundlePassw0rd!",
    # CTO r3: secrets under names the allowlist would never include, plus shapes
    # planted under innocent allowlisted keys — none may appear in the tar.
    "smtp-pass-planted-9f3a-BUNDLE",
    "webhook-auth-planted-Bearer-xyz99",
    "https://alice:PlantedUrlPass99@siem.example/hook",
    _JWT,
    _PEM,
    # CTO r4: nested JSON / empty-user redis URL / raw b64 under allowlisted names.
    _NESTED_PASSWORD,
    _NESTED_TOKEN,
    _REDIS_PASS,
    _RAW_B64_SECRET,
    _RAW_B64,
)


@pytest.fixture
def bundle_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    # Plant secrets where a naive bundle would copy them.
    redis.kv["swg:integrations:log_export"] = json.dumps(
        {
            "enabled": True,
            "destination_type": "webhook",
            "webhook_url": "https://siem.example/hook",
            "webhook_token": PLANTED_SECRETS[0],
            "format": "json",
        }
    )
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    monkeypatch.setenv("SWG_TEST_PLANTED_SECRET", PLANTED_SECRETS[1])
    monkeypatch.setenv("SWG_TEST_PLANTED_PASSWORD", PLANTED_SECRETS[2])
    monkeypatch.setenv("SWG_SMTP_PASS", PLANTED_SECRETS[3])
    monkeypatch.setenv("SWG_WEBHOOK_AUTH", PLANTED_SECRETS[4])
    # Innocent allowlisted keys carrying secret shapes — typed allowlist must withhold.
    monkeypatch.setenv(
        "DEV_MODE",
        json.dumps({"password": _NESTED_PASSWORD, "token": _NESTED_TOKEN}),
    )
    monkeypatch.setenv("SWG_APPLIANCE_MODE", f"redis://:{_REDIS_PASS}@10.213.0.5:6379/0")
    monkeypatch.setenv("EDGE_POLICY_ENABLED", _RAW_B64)
    monkeypatch.setenv("SWG_SIDECAR_ROLE", _JWT)
    monkeypatch.setenv("SWG_SSO_ENABLED", _PEM)
    # Free-text git sha path (versions.json) must not copy credential-shaped values.
    monkeypatch.setenv("SWG_GIT_SHA", PLANTED_SECRETS[5])
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")
    headers = {"Authorization": f"Bearer {tok}"}
    with TestClient(app_main.app) as client:
        yield client, headers


def test_support_bundle_admin_allowed_superadmin_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="admin1")
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/integrations/diagnostics/support-bundle",
            json={"consent": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
    # Brief: superadmin/admin may download.
    assert r.status_code == 200, r.text


def test_support_bundle_contains_no_planted_secrets(bundle_env) -> None:
    client, headers = bundle_env
    r = client.post(
        "/admin/integrations/diagnostics/support-bundle",
        json={"consent": True},
        headers=headers,
    )
    assert r.status_code == 200, r.text
    raw = r.content
    assert raw[:2] == b"\x1f\x8b", "support bundle must be gzip-compressed"
    buf = io.BytesIO(raw)
    text_blobs: list[str] = []
    with tarfile.open(fileobj=buf, mode="r:gz") as tar:
        names = tar.getnames()
        assert names, "bundle must contain files"
        assert any(
            "meta" in n or "version" in n or "health" in n or "config" in n for n in names
        ), f"bundle missing expected members: {names}"
        assert "config-redacted.json" in names
        for member in tar.getmembers():
            if not member.isfile():
                continue
            f = tar.extractfile(member)
            if f is None:
                continue
            data = f.read()
            try:
                text_blobs.append(data.decode("utf-8", "replace"))
            except Exception:
                text_blobs.append(data.decode("latin-1", "replace"))
    joined = "\n".join(text_blobs)
    for secret in PLANTED_SECRETS:
        assert secret not in joined, f"planted secret leaked in support bundle: {secret!r}"
    # Allowlist must not dump SWG_SMTP_PASS / SWG_WEBHOOK_AUTH by key either.
    assert "SWG_SMTP_PASS" not in joined
    assert "SWG_WEBHOOK_AUTH" not in joined


def test_config_snapshot_allowlist_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_SMTP_PASS", PLANTED_SECRETS[3])
    monkeypatch.setenv("SWG_WEBHOOK_AUTH", PLANTED_SECRETS[4])
    monkeypatch.setenv("SWG_RANDOM_SECRET_VALUE", "should-never-appear")
    monkeypatch.setenv(
        "DEV_MODE",
        json.dumps({"password": _NESTED_PASSWORD, "token": _NESTED_TOKEN}),
    )
    monkeypatch.setenv("SWG_APPLIANCE_MODE", f"redis://:{_REDIS_PASS}@10.213.0.5:6379/0")
    monkeypatch.setenv("EDGE_POLICY_ENABLED", _RAW_B64)
    monkeypatch.setenv("SWG_SIDECAR_ROLE", _JWT)
    snap = bundle_mod._config_snapshot()
    blob = json.dumps(snap)
    assert "SWG_SMTP_PASS" not in blob
    assert "SWG_WEBHOOK_AUTH" not in blob
    assert "should-never-appear" not in blob
    assert PLANTED_SECRETS[3] not in blob
    assert PLANTED_SECRETS[4] not in blob
    assert _NESTED_PASSWORD not in blob
    assert _NESTED_TOKEN not in blob
    assert _REDIS_PASS not in blob
    assert _RAW_B64 not in blob
    assert _RAW_B64_SECRET not in blob
    assert _JWT not in blob
    # Typed refusal marker for unexpected shapes under allowlisted keys.
    env_safe = snap.get("env_safe") or {}
    for key in (
        "DEV_MODE",
        "SWG_APPLIANCE_MODE",
        "EDGE_POLICY_ENABLED",
        "SWG_SIDECAR_ROLE",
    ):
        if key in env_safe:
            assert env_safe[key] == "<withheld: unexpected value>"
