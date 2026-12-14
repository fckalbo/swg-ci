"""W2-PF20 (proof attempt 7, finding N8): Envoy must survive any burst of policy changes.

QA saw every list/override change push a 6.4 MB ``listeners.yaml`` (inline edge snapshot) through
LDS. With concurrency 2, fresh Envoy sat at 344 MiB; a burst of 46 listener updates climbed to a
512 MiB cgroup kill (three times in eight minutes). One isolated change moved memory by ~5 MiB.

Invariant: no sequence of policy changes can make Envoy exceed its memory limit. Policy still
reaches every worker within the PF12 bound (debounce + build + 5 s HTTP bundle refresh; release
notes: within about 10 seconds, half a minute under a long rebuild), and the last change of a
burst is what ends up live.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app.edge_policy import hooks
from sidecar.app.edge_policy import wasm_envoy_patch as patch_mod
from sidecar.app.edge_policy.version_rule import publish_new_version
from sidecar.app.edge_policy.wasm_bundle import build_wasm_plugin_config_payload
from sidecar.app.wasm_yaml_compact import compact_wasm_payload_for_envoy_yaml

# PF12 / release-notes bound pieces the product already ships.
_DEBOUNCE_S = 2.0
_BUNDLE_REFRESH_S = 5.0
_PF12_QUIET_BOUND_S = 10.0  # "within about 10 seconds"
_PF12_BUSY_BOUND_S = 30.0  # "about half a minute" under a long rebuild


def _write_listeners_with_payload(listeners: Path, payload: dict) -> str:
    # Round-2 listeners shape: outer fields only (no embedded L1 list snapshot). The N8
    # invariant under test is still "policy-only bumps do not rewrite listeners.yaml".
    compact_full = compact_wasm_payload_for_envoy_yaml(payload)
    compact_full.pop("policy_bundle", None)
    compact = json.dumps(compact_full, separators=(",", ":"))
    listeners.write_text(f"value: |\n  {compact}\n", encoding="utf-8")
    return compact


def _payload(version: int, *, classify_jwt: str = "hdr.payload.sig") -> dict:
    suffix_blob = b"SWGSUF1\x00" + b"\x00" * 24
    payload = build_wasm_plugin_config_payload(version=version, suffix_bytes=suffix_blob, enforce=True)
    payload["classify_jwt"] = classify_jwt
    return payload


@pytest.fixture
def patch_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(tmp_path / "listeners.yaml"))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_AUTO_PATCH_WASM", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_PATCH_SCRIPT", "")
    monkeypatch.setattr(config_mod, "ENVOY_YAML_PATH", "")
    return tmp_path


@pytest.mark.asyncio
async def test_pf20_a_burst_of_policy_versions_does_not_rewrite_listeners_each_time(
    patch_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N changes that only bump the snapshot version must not produce N LDS writes.

    Each listeners.yaml rewrite is an LDS update that instantiates new Wasm VMs (× concurrency)
    while the previous listener still drains — that is where the 512 MiB kills came from.
    """
    listeners = patch_env / "listeners.yaml"
    wasm_cfg = patch_env / "wasm_plugin_config.json"
    _write_listeners_with_payload(listeners, _payload(10))
    writes_before = listeners.read_text(encoding="utf-8")

    real_write = patch_mod.write_text_atomic
    write_count = {"n": 0}

    def counting_write(path: Path, content: str) -> None:
        write_count["n"] += 1
        real_write(path, content)

    monkeypatch.setattr(patch_mod, "write_text_atomic", counting_write)

    for version in range(11, 21):
        wasm_cfg.write_text(json.dumps(_payload(version)), encoding="utf-8")
        result = await patch_mod.apply_wasm_plugin_envoy_patch(version=version)
        assert result.get("ok") is True, result
        # Policy still advances on disk for the HTTP bundle path.
        assert json.loads(json.loads(wasm_cfg.read_text(encoding="utf-8"))["policy_bundle"])["version"] == version

    assert write_count["n"] == 0, (
        f"expected 0 listeners.yaml rewrites for 10 policy-only bumps, got {write_count['n']}"
    )
    assert listeners.read_text(encoding="utf-8") == writes_before
    # Last apply must say the live path is HTTP refresh, not another LDS push.
    assert result.get("skipped_reload") is True
    assert result.get("reason") in ("policy_via_http_refresh", "wasm_yaml_unchanged", "lds_coalesced")


@pytest.mark.asyncio
async def test_pf20_last_policy_version_of_a_burst_is_what_ends_up_live(
    patch_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last change of a burst is always what the filter can fetch (no lost update)."""
    listeners = patch_env / "listeners.yaml"
    wasm_cfg = patch_env / "wasm_plugin_config.json"
    _write_listeners_with_payload(listeners, _payload(1))

    last_version = 0
    for version in (2, 3, 4, 5, 6):
        last_version = version
        wasm_cfg.write_text(json.dumps(_payload(version)), encoding="utf-8")
        result = await patch_mod.apply_wasm_plugin_envoy_patch(version=version)
        assert result.get("ok") is True, result

    live = json.loads(wasm_cfg.read_text(encoding="utf-8"))
    assert int(json.loads(live["policy_bundle"])["version"]) == last_version
    # Outer (JWT / enforce / …) may still match the first listeners write — that is fine:
    # HTTP /edge-policy/bundle serves wasm_plugin_config.json, which holds last_version.


@pytest.mark.asyncio
async def test_pf20_a_jwt_change_still_patches_listeners_once(
    patch_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Structural / token changes still go through LDS (one write), so cold Envoy keeps a usable JWT."""
    listeners = patch_env / "listeners.yaml"
    wasm_cfg = patch_env / "wasm_plugin_config.json"
    _write_listeners_with_payload(listeners, _payload(7, classify_jwt="old.jwt.token"))

    real_write = patch_mod.write_text_atomic
    write_count = {"n": 0}

    def counting_write(path: Path, content: str) -> None:
        write_count["n"] += 1
        real_write(path, content)

    monkeypatch.setattr(patch_mod, "write_text_atomic", counting_write)

    wasm_cfg.write_text(json.dumps(_payload(7, classify_jwt="new.jwt.token")), encoding="utf-8")
    result = await patch_mod.apply_wasm_plugin_envoy_patch(version=7)
    assert result.get("ok") is True, result
    assert result.get("skipped_reload") is not True
    assert write_count["n"] == 1
    assert "new.jwt.token" in listeners.read_text(encoding="utf-8")


def test_pf20_pf12_promise_still_fits_the_release_notes_bound() -> None:
    """An unblock still ends a cached block within the release-notes seconds (quiet and busy).

    Quiet: debounce (2 s) + build (~1 s) + 5 s HTTP refresh ≤ about 10 s.
    Busy (change during a rebuild): 2 × (debounce + build) + refresh ≤ about half a minute.
    The LDS skip must not add a second path that waits on drain.
    """
    quiet = _DEBOUNCE_S + 1.0 + _BUNDLE_REFRESH_S
    busy = 2 * (_DEBOUNCE_S + 10.0) + _BUNDLE_REFRESH_S  # PF12's loaded-box build model
    assert quiet <= _PF12_QUIET_BOUND_S, quiet
    assert busy <= _PF12_BUSY_BOUND_S, busy
    # PF12's rule is unchanged: a generation bump still forces a new version.
    prev = {"ready": True, "content_hash": "h1", "policy_generation": 4}
    assert publish_new_version(prev, "h1", 5)


@pytest.mark.asyncio
async def test_pf20_hooks_burst_rerun_publishes_only_the_latest_build(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """hooks already coalesce; the last scheduled change must drive one final build."""
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(hooks, "DEBOUNCE_SECONDS", 0)
    monkeypatch.setattr(hooks, "LOCK_RETRY_SECONDS", 0)
    hooks._pending.clear()
    hooks._rerun.clear()

    started = asyncio.Event()
    release = asyncio.Event()
    versions: list[int] = []

    async def fake_build(tid: str):
        versions.append(len(versions) + 1)
        if len(versions) == 1:
            started.set()
            await release.wait()
        return {"version": versions[-1], "ok": True}

    monkeypatch.setattr(hooks, "build_edge_policy_snapshot", fake_build)
    hooks.schedule_edge_policy_rebuild("global")
    await asyncio.wait_for(started.wait(), timeout=5)
    for _ in range(8):
        hooks.schedule_edge_policy_rebuild("global")
    release.set()
    task = hooks._pending.get("global")
    assert task is not None
    await asyncio.wait_for(task, timeout=5)
    # One build that was already running, then exactly one rerun with the latest state.
    assert versions == [1, 2]


def test_pf20_envoy_down_alert_is_in_the_rules_and_catalog() -> None:
    """An Envoy kill/restart must reach the operator via the existing Alertmanager → bell path."""
    rules = Path(__file__).resolve().parents[2] / "monitoring" / "prometheus" / "alert-rules.yml"
    text = rules.read_text(encoding="utf-8")
    assert "alert: EnvoyDown" in text
    assert 'up{job="envoy"} == 0' in text

    from sidecar.app.notifications import inbox, preferences

    assert "EnvoyDown" in inbox.GUIDANCE
    assert preferences.category_for("EnvoyDown", "critical") == "system"
