"""W2-PF20 round 2: Envoy restart alert + no stale embedded list on restart (N8).

Round 1 stopped policy-only LDS pushes and added EnvoyDown. Gaps this round closes:

1. EnvoyDown never fires on a fast Docker restart (scrape 15 s, ``for: 15s``): a kill
   that is back within one or two scrapes never holds ``up == 0`` for 15 s. Need a
   restart alert from ``envoy_server_uptime``.
2. After round 1, ``listeners.yaml`` keeps the list snapshot from the last *structural*
   patch. A restarted Envoy loads that snapshot before its first HTTP fetch — and the
   usual structural writer is JWT renewal (~12 min), far past PF12's ~10 s promise.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app.classify_service_token import (
    ENVOY_DRAIN_SECONDS,
    runtime_token_min_remaining_seconds,
    runtime_token_ttl_seconds,
)
from sidecar.app.edge_policy import wasm_envoy_patch as patch_mod
from sidecar.app.edge_policy.wasm_bundle import build_wasm_plugin_config_payload
from sidecar.app.wasm_yaml_compact import compact_wasm_payload_for_envoy_yaml

_PF12_QUIET_BOUND_S = 10.0
_BUNDLE_FETCH_STEADY_S = 5.0


def _payload(version: int, *, classify_jwt: str = "hdr.payload.sig") -> dict:
    suffix_blob = b"SWGSUF1\x00" + b"\x00" * 24
    payload = build_wasm_plugin_config_payload(version=version, suffix_bytes=suffix_blob, enforce=True)
    payload["classify_jwt"] = classify_jwt
    return payload


def _write_listeners_with_full_snapshot(listeners: Path, payload: dict) -> None:
    """Round-1 shape: listeners.yaml still embeds the compact policy_bundle (stale risk)."""
    compact = json.dumps(compact_wasm_payload_for_envoy_yaml(payload), separators=(",", ":"))
    listeners.write_text(f"value: |\n  {compact}\n", encoding="utf-8")


@pytest.fixture
def patch_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(tmp_path / "listeners.yaml"))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_AUTO_PATCH_WASM", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_PATCH_SCRIPT", "")
    monkeypatch.setattr(config_mod, "ENVOY_YAML_PATH", "")
    return tmp_path


def test_pf20_r2_worst_case_embedded_snapshot_age_exceeds_pf12_without_strip() -> None:
    """State the worst-case age of an embedded list after round 1 (from the code).

    Structural LDS still runs when the classify JWT is renewed on an unchanged-policy
    heartbeat (snapshot_builder content_unchanged path). Renewal interval after a mint:

        runtime_token_ttl_seconds() - runtime_token_min_remaining_seconds()

    With defaults (EDGE_POLICY_SNAPSHOT_SECONDS=60, drain=600, skew=60) that is 720 s —
    seventy times PF12's quiet bound. A restarted Envoy that loads that embedded list
    can Allow from a removed entry until its first HTTP fetch *only if* the file still
    carries a snapshot; this test pins the age so the fix must bring the restart-time
    bound back inside PF12 (no embedded list → L1 unloaded until fetch ≤ 5 s).
    """
    min_rem = runtime_token_min_remaining_seconds()
    ttl = runtime_token_ttl_seconds()
    assert min_rem == (
        int(config_mod.EDGE_POLICY_SNAPSHOT_SECONDS) + ENVOY_DRAIN_SECONDS
        + int(config_mod.CLASSIFY_SERVICE_TOKEN_REFRESH_SKEW_SECONDS)
    ), min_rem
    renew_after = ttl - min_rem
    assert renew_after > _PF12_QUIET_BOUND_S, renew_after
    assert renew_after >= 600, renew_after  # at least the drain window in practice
    # HTTP fetch bound the fix relies on (Rust BUNDLE_FETCH_STEADY_MS / INITIAL 1 s).
    assert _BUNDLE_FETCH_STEADY_S <= _PF12_QUIET_BOUND_S


def test_pf20_r2_envoy_restarted_alert_is_in_the_rules_and_catalog() -> None:
    """Fast restart signal must reach the bell like EnvoyDown (round 1)."""
    rules = Path(__file__).resolve().parents[2] / "monitoring" / "prometheus" / "alert-rules.yml"
    text = rules.read_text(encoding="utf-8")
    assert "alert: EnvoyRestarted" in text
    assert "envoy_server_uptime" in text
    # Keep the stay-down alert; do not replace it.
    assert "alert: EnvoyDown" in text
    assert 'up{job="envoy"} == 0' in text

    from sidecar.app.notifications import inbox, preferences

    assert "EnvoyRestarted" in inbox.GUIDANCE
    assert preferences.category_for("EnvoyRestarted", "critical") == "system"


@pytest.mark.asyncio
async def test_pf20_r2_restart_time_listeners_carry_no_list_snapshot(
    patch_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A structural patch must leave listeners.yaml without a policy_bundle.

    Rust at HEAD: ``a_ports_only_bundle_with_no_snapshot_keeps_l1_unloaded`` and
    ``a_bundle_with_a_snapshot_loads_when_l1_was_not_preloaded`` — with no embedded
    snapshot the filter defers every host to the sidecar until the first successful
    ``/edge-policy/bundle`` fetch (≤ 5 s), which is inside PF12's ~10 s promise.
    Bound stated by this test: embedded list age on restart is 0 (none embedded).
    """
    listeners = patch_env / "listeners.yaml"
    wasm_cfg = patch_env / "wasm_plugin_config.json"
    # Start from the round-1 shape (stale-capable embedded snapshot) and a JWT change
    # that forces a structural write.
    old = _payload(40, classify_jwt="old.jwt.token")
    _write_listeners_with_full_snapshot(listeners, old)
    assert "policy_bundle" in listeners.read_text(encoding="utf-8")
    assert "suffix_b64" in listeners.read_text(encoding="utf-8")

    wasm_cfg.write_text(json.dumps(_payload(50, classify_jwt="new.jwt.token")), encoding="utf-8")
    result = await patch_mod.apply_wasm_plugin_envoy_patch(version=50)
    assert result.get("ok") is True, result
    assert result.get("skipped_reload") is not True

    text = listeners.read_text(encoding="utf-8")
    assert "new.jwt.token" in text
    assert "policy_bundle" not in text, (
        "restart-time load must not embed a list snapshot "
        f"(would be up to ~{runtime_token_ttl_seconds() - runtime_token_min_remaining_seconds()}s stale)"
    )
    assert "suffix_b64" not in text
    # Outer fields the filter needs at configure time stay.
    assert "classify_jwt" in text
    assert "policy_dir" in text


@pytest.mark.asyncio
async def test_pf20_r2_policy_only_bump_still_skips_lds_when_no_snapshot_embedded(
    patch_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 1's LDS skip remains: version-only bumps must not rewrite listeners.yaml."""
    listeners = patch_env / "listeners.yaml"
    wasm_cfg = patch_env / "wasm_plugin_config.json"
    # Simulate post-fix shape: outer fields only (no policy_bundle).
    outer = _payload(10)
    outer_line = {k: v for k, v in outer.items() if k != "policy_bundle"}
    listeners.write_text(
        "value: |\n  " + json.dumps(outer_line, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    before = listeners.read_text(encoding="utf-8")

    write_count = {"n": 0}
    real_write = patch_mod.write_text_atomic

    def counting_write(path: Path, content: str) -> None:
        write_count["n"] += 1
        real_write(path, content)

    monkeypatch.setattr(patch_mod, "write_text_atomic", counting_write)

    for version in range(11, 16):
        wasm_cfg.write_text(json.dumps(_payload(version)), encoding="utf-8")
        result = await patch_mod.apply_wasm_plugin_envoy_patch(version=version)
        assert result.get("ok") is True, result
        # Every bump takes the policy-only skip; never a coalesced (pending) LDS write.
        assert result.get("reason") == "policy_via_http_refresh", result
        assert result.get("skipped_reload") is True, result

    assert write_count["n"] == 0
    assert listeners.read_text(encoding="utf-8") == before
    assert result.get("reason") == "policy_via_http_refresh"


@pytest.mark.asyncio
async def test_pf20_r2_stale_embedded_snapshot_is_stripped_even_when_outer_matches(
    patch_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Migration: outer fields already match but a leftover policy_bundle must be removed."""
    listeners = patch_env / "listeners.yaml"
    wasm_cfg = patch_env / "wasm_plugin_config.json"
    payload = _payload(7, classify_jwt="same.jwt.token")
    wasm_cfg.write_text(json.dumps(payload), encoding="utf-8")
    _write_listeners_with_full_snapshot(listeners, payload)
    assert "policy_bundle" in listeners.read_text(encoding="utf-8")

    result = await patch_mod.apply_wasm_plugin_envoy_patch(version=7)
    assert result.get("ok") is True, result
    assert result.get("skipped_reload") is not True
    assert "policy_bundle" not in listeners.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_pf20_r2_lds_coalesce_is_cross_process(
    patch_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two sidecar worker processes must not each drive an LDS write for one burst.

    ``_lds_lock`` is an asyncio.Lock (one per process). ``listeners_yaml_lock`` only
    serialises the file bytes — both processes can still finish a write and each
    produce an LDS generation. Coalescing must therefore use a cross-process lock:
    a second process that finds the LDS section busy returns ``lds_coalesced`` and
    the holder flushes the latest on-disk config once more.
    """
    listeners = patch_env / "listeners.yaml"
    wasm_cfg = patch_env / "wasm_plugin_config.json"
    _write_listeners_with_full_snapshot(listeners, _payload(1, classify_jwt="tok-a"))
    wasm_cfg.write_text(json.dumps(_payload(1, classify_jwt="tok-b")), encoding="utf-8")

    lock_path = patch_mod._lds_session_lock_path(listeners)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    import fcntl

    fcntl.flock(lock_fd, fcntl.LOCK_EX)

    held = threading.Event()
    release = threading.Event()
    held.set()

    def _hold() -> None:
        # Keep the flock in this "other process" until the test releases it.
        held.wait(timeout=0)
        release.wait(timeout=10)

    holder = threading.Thread(target=_hold, daemon=True)
    holder.start()
    # The lock is already held by lock_fd in this process — that is enough to make
    # LOCK_NB fail for the apply path (same as another worker holding it).
    try:
        result = await asyncio.wait_for(
            patch_mod.apply_wasm_plugin_envoy_patch(version=1),
            timeout=5,
        )
        assert result.get("ok") is True, result
        assert result.get("reason") == "lds_coalesced"
        assert result.get("skipped_reload") is True
        # Pending marker so the holder flushes latest when it finishes.
        pending = patch_mod._lds_pending_path(listeners)
        assert pending.is_file(), "cross-process coalesce must leave a pending marker"
    finally:
        release.set()
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
        holder.join(timeout=2)
