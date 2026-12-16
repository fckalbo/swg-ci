"""W5-ACCESS-P1 Slice A — enforced sensors (fail-first)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config
from sidecar.app.access import compile as compile_mod
from sidecar.app.access import store as access_store
from sidecar.app.ztna import config_render


def _secrets(tmp_path: Path) -> Path:
    secrets = tmp_path / "secrets"
    secrets.mkdir(exist_ok=True)
    (secrets / "shared_secret").write_text("fixture-shared-secret-value-32bytes==\n", encoding="utf-8")
    (secrets / "cookie_secret").write_text("fixture-cookie-secret-value-32bytes==\n", encoding="utf-8")
    (secrets / "oidc_client_secret").write_text("fixture-oidc-client-secret-value-xx\n", encoding="utf-8")
    return secrets


async def _prep_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    secrets = _secrets(tmp_path)
    out = tmp_path / "pomerium.yaml"
    monkeypatch.setattr(config, "POMERIUM_CONFIG_PATH", str(out))
    monkeypatch.setattr(config, "POMERIUM_CONFIG_TEMPLATE", "")
    monkeypatch.setattr(config, "POMERIUM_SECRETS_DIR", str(secrets))
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET", "")
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET_FILE", "")
    monkeypatch.setattr(config, "SWG_MGMT_IP", "10.213.0.10")
    monkeypatch.setattr(config, "SWG_DATA_IP", "10.213.0.11")
    monkeypatch.setattr(config, "FF_ZTNA_ENABLED", True)
    return out


@pytest.mark.asyncio
async def test_half_pomerium_not_enforced_when_inactive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "FF_ZTNA_ENABLED", False)
    monkeypatch.setattr(
        "sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=False)
    )
    assert await compile_mod.async_half_pomerium() != "enforced"


@pytest.mark.asyncio
async def test_half_pomerium_enforced_requires_ping(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    await _prep_paths(monkeypatch, tmp_path)
    monkeypatch.setattr("sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=True))
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=False)
    )
    # Even with a green compile status on disk, ping false ⇒ not enforced
    await access_store.save_compile_status(
        "global",
        {"last_compile_ok": True, "pomerium_hash": "sha256:dead"},
    )
    assert await compile_mod.async_half_pomerium() != "enforced"
    can = await compile_mod.can_access(
        "global", user="alice@example.com", system="timesheets", system_kind="private_app"
    )
    assert can["allowed"] is False
    assert can["dataplane_enforced"] is False


@pytest.mark.asyncio
async def test_half_pomerium_not_enforced_when_domain_acl(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    out = await _prep_paths(monkeypatch, tmp_path)
    monkeypatch.setattr("sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=True))
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )
    out.write_text(
        'routes:\n  - from: "https://x"\n    allowed_domains:\n      - "ai-swg.local"\n',
        encoding="utf-8",
    )
    digest = "sha256:" + __import__("hashlib").sha256(out.read_bytes()).hexdigest()
    await access_store.save_compile_status(
        "global", {"last_compile_ok": True, "pomerium_hash": digest}
    )
    monkeypatch.setattr(
        "sidecar.app.ztna.store.list_apps",
        AsyncMock(return_value=[{"app_id": "t", "enabled": True, "allowed_domains": ["ai-swg.local"]}]),
    )
    assert await compile_mod.async_half_pomerium() != "enforced"


@pytest.mark.asyncio
async def test_half_pomerium_not_enforced_when_yaml_unreadable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    await _prep_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(config, "POMERIUM_CONFIG_PATH", str(tmp_path / "missing.yaml"))
    monkeypatch.setattr("sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=True))
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )
    await access_store.save_compile_status(
        "global", {"last_compile_ok": True, "pomerium_hash": "sha256:abc"}
    )
    assert await compile_mod.async_half_pomerium() != "enforced"


@pytest.mark.asyncio
async def test_half_pomerium_not_enforced_without_compile_ok(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    out = await _prep_paths(monkeypatch, tmp_path)
    out.write_text('routes:\n  - from: "https://x"\n    allowed_users:\n      - "a@b.c"\n', encoding="utf-8")
    monkeypatch.setattr("sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=True))
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )
    await access_store.save_compile_status("global", {"last_compile_ok": False, "pomerium_hash": "sha256:x"})
    assert await compile_mod.async_half_pomerium() != "enforced"
    await access_store.save_compile_status("global", {})
    assert await compile_mod.async_half_pomerium() != "enforced"


@pytest.mark.asyncio
async def test_half_pomerium_not_enforced_without_yaml_hash(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    out = await _prep_paths(monkeypatch, tmp_path)
    out.write_text('routes:\n  - from: "https://x"\n    allowed_users:\n      - "a@b.c"\n', encoding="utf-8")
    monkeypatch.setattr("sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=True))
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )
    await access_store.save_compile_status(
        "global", {"last_compile_ok": True, "pomerium_hash": None}
    )
    assert await compile_mod.async_half_pomerium() != "enforced"


@pytest.mark.asyncio
async def test_half_pomerium_not_enforced_when_yaml_hash_mismatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    out = await _prep_paths(monkeypatch, tmp_path)
    out.write_text('routes:\n  - from: "https://x"\n    allowed_users:\n      - "a@b.c"\n', encoding="utf-8")
    monkeypatch.setattr("sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=True))
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )
    await access_store.save_compile_status(
        "global", {"last_compile_ok": True, "pomerium_hash": "sha256:not-the-file"}
    )
    assert await compile_mod.async_half_pomerium() != "enforced"


@pytest.mark.asyncio
async def test_compile_failure_sets_last_compile_ok_false(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    await _prep_paths(monkeypatch, tmp_path)
    monkeypatch.setattr("sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=True))
    await access_store.save_compile_status(
        "global",
        {"last_compile_ok": True, "pomerium_hash": "sha256:stale"},
    )

    async def _boom(*_a, **_k):
        raise RuntimeError("inject_render_failure")

    monkeypatch.setattr(compile_mod, "_build_decisions", _boom)

    with pytest.raises(RuntimeError, match="inject_render_failure"):
        await compile_mod.compile_tenant("global", dry_run=False)

    status = await access_store.load_compile_status("global")
    assert status.get("last_compile_ok") is False
    assert status.get("pomerium_hash") in (None, "")


@pytest.mark.asyncio
async def test_can_access_false_when_pomerium_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    await _prep_paths(monkeypatch, tmp_path)
    monkeypatch.setattr("sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=True))
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        compile_mod,
        "_build_decisions",
        AsyncMock(return_value=([], [], {})),
    )
    out = await compile_mod.can_access(
        "global", user="alice@example.com", system="timesheets", system_kind="private_app"
    )
    assert out["dataplane_enforced"] is False
    assert out["allowed"] is False


@pytest.mark.asyncio
async def test_access_enforced_predicate_helper_exposes_sensors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Sibling ACCESS field helper must not treat process-ok as enforced."""
    out = await _prep_paths(monkeypatch, tmp_path)
    monkeypatch.setattr("sidecar.app.ztna.store.ztna_active", AsyncMock(return_value=True))
    monkeypatch.setattr(
        "sidecar.app.ztna.pomerium_client.ping_pomerium", AsyncMock(return_value=True)
    )
    # YAML with domains → not enforced even if ping ok
    out.write_text(
        'routes:\n  - from: "https://x"\n    allowed_domains:\n      - "corp.example"\n',
        encoding="utf-8",
    )
    digest = "sha256:" + __import__("hashlib").sha256(out.read_bytes()).hexdigest()
    await access_store.save_compile_status(
        "global", {"last_compile_ok": True, "pomerium_hash": digest}
    )
    pred = await compile_mod.access_enforced_predicate(tenant="global")
    assert pred["enforced"] is False
    assert pred["pomerium_up"] is True
    assert "domain_acl" in pred["reasons"] or pred.get("domain_acl_present") is True
