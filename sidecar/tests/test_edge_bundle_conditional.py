"""W2-PF8 (R28, finding 15): the filter asks for the policy bundle often; the sidecar answers cheaply when
nothing changed.

On the proof box an unblock took 60-64 s (77 s under the full regression run): the filter learns a policy
change only from its bundle refresh, every 60 s per worker, after the sidecar's 2 s debounce and the
snapshot build. The filter now refreshes every 5 s and says which version it has
(``x-amastan-have-version``); when the sidecar's snapshot is that version it answers without the snapshot
body (the port lists and the AI guard ride on every answer, as before), and it parses the snapshot file
once per change, not once per request.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config
from sidecar.app.auth import Identity
from sidecar.app.edge_policy import bundle_route, snapshot_builder

WASM = Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["service"])


def _write(dirpath: Path, version: int, marker: str) -> Path:
    inner = {"version": version, "suffix_b64": "AA==", "block_exact": [marker]}
    path = dirpath / "wasm_plugin_config.json"
    path.write_text(json.dumps({"policy_bundle": json.dumps(inner), "content_hash": f"h{version}"}), encoding="utf-8")
    return path


def _request(have: str | None) -> MagicMock:
    req = MagicMock()
    req.headers = {} if have is None else {"x-amastan-have-version": have}
    return req


@pytest.fixture
def snap(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(bundle_route, "_live_ai_guard", AsyncMock(return_value={"enabled": False, "apps": []}))
    monkeypatch.setattr(snapshot_builder, "effective_http_ports", AsyncMock(return_value=[80, 443, 8080]))
    monkeypatch.setattr(snapshot_builder, "effective_connect_ports", AsyncMock(return_value=[443]))
    bundle_route._SNAPSHOT_CACHE.clear()
    return tmp_path


@pytest.mark.asyncio
async def test_the_same_version_gets_no_snapshot_body_but_still_the_ports(snap) -> None:
    _write(snap, 41, "blocked.example")
    body = await bundle_route.edge_policy_bundle(_request("41"), WASM)
    assert body["version"] == 41 and body["bundle"] is None
    assert body["http_ports"] == [80, 443, 8080] and body["connect_ports"] == [443] and "ai_guard" in body


@pytest.mark.asyncio
async def test_another_or_no_version_gets_the_whole_snapshot(snap) -> None:
    _write(snap, 42, "blocked.example")
    for have in ("41", "0", "", "not-a-number", None):
        body = await bundle_route.edge_policy_bundle(_request(have), WASM)
        assert body["version"] == 42 and body["bundle"]["block_exact"] == ["blocked.example"], have


@pytest.mark.asyncio
async def test_the_snapshot_file_is_parsed_once_per_change(snap, monkeypatch) -> None:
    path = _write(snap, 43, "a.example")
    loads = []
    real = bundle_route.json.loads
    monkeypatch.setattr(bundle_route.json, "loads", lambda s, *a, **k: (loads.append(1), real(s, *a, **k))[1])
    for _ in range(5):
        await bundle_route.edge_policy_bundle(_request("43"), WASM)
    first = len(loads)
    assert first <= 2, "outer and inner JSON once"
    _write(snap, 44, "b.example")
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
    body = await bundle_route.edge_policy_bundle(_request("43"), WASM)
    assert body["version"] == 44 and body["bundle"]["block_exact"] == ["b.example"]
    assert len(loads) > first, "a changed file is read again"


@pytest.mark.asyncio
async def test_a_missing_or_broken_snapshot_still_answers_ports_only(snap) -> None:
    body = await bundle_route.edge_policy_bundle(_request("9"), WASM)
    assert body["version"] == 0 and body["bundle"] is None and body["http_ports"] == [80, 443, 8080]
    (snap / "wasm_plugin_config.json").write_text("{not json", encoding="utf-8")
    body = await bundle_route.edge_policy_bundle(_request("9"), WASM)
    assert body["version"] == 0 and body["bundle"] is None


@pytest.mark.asyncio
async def test_only_the_filter_may_ask(snap) -> None:
    from fastapi import HTTPException

    _write(snap, 45, "x.example")
    with pytest.raises(HTTPException) as e:
        await bundle_route.edge_policy_bundle(_request("45"), Identity(user_id="alice", tenant_id="global", claims={}))
    assert e.value.status_code == 403
