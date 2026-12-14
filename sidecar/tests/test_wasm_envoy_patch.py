"""Automated Wasm plugin Envoy YAML patch after snapshot builds."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from sidecar.app import config as config_mod
from sidecar.app.edge_policy import wasm_envoy_patch as patch_mod
from sidecar.app.edge_policy.envoy_reload import trigger_envoy_policy_reload
from sidecar.app.edge_policy.wasm_bundle import build_wasm_plugin_config_payload


def test_patch_wasm_config_into_listeners_yaml(tmp_path: Path) -> None:
    suffix_blob = b"SWGSUF1\x00" + b"\x00" * 24
    payload = build_wasm_plugin_config_payload(version=42, suffix_bytes=suffix_blob, enforce=True)
    wasm_cfg = tmp_path / "wasm_plugin_config.json"
    wasm_cfg.write_text(json.dumps(payload), encoding="utf-8")

    listeners = tmp_path / "listeners.yaml"
    listeners.write_text(
        "\n".join(
            [
                "resources:",
                "  configuration:",
                "    value: |",
                '      {"policy_dir":"/old","shadow":true,"enforce":false}',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    assert patch_mod.patch_wasm_config_into_yaml_file(wasm_cfg, listeners) == "patched"
    text = listeners.read_text(encoding="utf-8")
    # W2-PF20 r2: listeners carry outer fields only (no embedded L1 list snapshot).
    assert "policy_dir" in text
    assert "classify_jwt" in text or "enforce" in text
    assert "policy_bundle" not in text
    assert "suffix_b64" not in text
    assert "/old" not in text


def test_patch_wasm_config_skips_unchanged_yaml(tmp_path: Path) -> None:
    suffix_blob = b"SWGSUF1\x00" + b"\x00" * 24
    payload = build_wasm_plugin_config_payload(version=42, suffix_bytes=suffix_blob, enforce=True)
    wasm_cfg = tmp_path / "wasm_plugin_config.json"
    wasm_cfg.write_text(json.dumps(payload), encoding="utf-8")
    # Same stripped line the patch helper writes (no policy_bundle).
    compact = patch_mod._compact_wasm_line(wasm_cfg)
    listeners = tmp_path / "listeners.yaml"
    listeners.write_text(f"value: |\n  {compact}\n", encoding="utf-8")
    assert patch_mod.patch_wasm_config_into_yaml_file(wasm_cfg, listeners) == "unchanged"


@pytest.mark.asyncio
async def test_apply_wasm_plugin_envoy_patch_patches_without_envoy_admin_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(tmp_path / "listeners.yaml"))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_AUTO_PATCH_WASM", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_PATCH_SCRIPT", "")
    monkeypatch.setattr(config_mod, "ENVOY_YAML_PATH", "")
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", ["http://envoy-a:9901"])
    monkeypatch.setattr(config_mod, "ENVOY_HTTPS_LISTENER_NAME", "https_listener")

    suffix_blob = b"SWGSUF1\x00" + b"\x00" * 24
    payload = build_wasm_plugin_config_payload(version=99, suffix_bytes=suffix_blob)
    wasm_cfg = tmp_path / "wasm_plugin_config.json"
    wasm_cfg.write_text(json.dumps(payload), encoding="utf-8")
    listeners = tmp_path / "listeners.yaml"
    listeners.write_text(
        "value: |\n"
        '  {"policy_dir":"/etc/envoy/policy","shadow":false,"enforce":false,"policy_bundle":"{}"}\n',
        encoding="utf-8",
    )

    posts: list[str] = []

    async def _record_post(self, url, *a, **k):
        posts.append(str(url))
        raise AssertionError("no Envoy admin request may be made")

    monkeypatch.setattr(httpx.AsyncClient, "post", _record_post)

    result = await patch_mod.apply_wasm_plugin_envoy_patch(version=99)
    assert result.get("ok") is True
    assert result.get("skipped_reload") is not True
    assert result.get("patched", {}).get("listeners") == "patched"
    text = listeners.read_text(encoding="utf-8")
    assert "policy_bundle" not in text
    assert "suffix_b64" not in text
    assert posts == []


@pytest.mark.asyncio
async def test_apply_wasm_plugin_envoy_patch_skips_drain_when_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(tmp_path / "listeners.yaml"))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_AUTO_PATCH_WASM", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_PATCH_SCRIPT", "")
    monkeypatch.setattr(config_mod, "ENVOY_YAML_PATH", "")

    suffix_blob = b"SWGSUF1\x00" + b"\x00" * 24
    payload = build_wasm_plugin_config_payload(version=99, suffix_bytes=suffix_blob)
    wasm_cfg = tmp_path / "wasm_plugin_config.json"
    wasm_cfg.write_text(json.dumps(payload), encoding="utf-8")
    compact = patch_mod._compact_wasm_line(wasm_cfg)
    listeners = tmp_path / "listeners.yaml"
    listeners.write_text(f"value: |\n  {compact}\n", encoding="utf-8")

    drain = AsyncMock()
    monkeypatch.setattr(patch_mod, "trigger_envoy_policy_reload", drain)

    result = await patch_mod.apply_wasm_plugin_envoy_patch(version=99)
    assert result.get("ok") is True
    assert result.get("skipped_reload") is True
    drain.assert_not_awaited()


@pytest.mark.asyncio
async def test_apply_wasm_plugin_envoy_patch_skips_when_listeners_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", "")
    result = await patch_mod.apply_wasm_plugin_envoy_patch(version=1)
    assert result.get("skipped") is True


@pytest.mark.asyncio
async def test_trigger_envoy_policy_reload_captures_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", ["http://envoy-a:9901"])
    monkeypatch.setattr(config_mod, "ENVOY_HTTPS_LISTENER_NAME", "https_listener")

    captured: list[dict] = []

    class FakeResp:
        status_code = 200
        text = "OK"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, params=None):
            captured.append({"url": url, "params": params})
            return FakeResp()

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: FakeClient())

    await trigger_envoy_policy_reload()
    assert captured == []
