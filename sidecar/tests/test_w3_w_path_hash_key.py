"""W3-W F-159: edge bundle carries a per-generation path_hash_key and appeal_base_url."""

from __future__ import annotations

from sidecar.app.edge_policy import wasm_bundle


def test_path_hash_key_stable_for_same_generation(tmp_path):
    a = wasm_bundle.path_hash_key_for_generation(42, store_dir=tmp_path)
    b = wasm_bundle.path_hash_key_for_generation(42, store_dir=tmp_path)
    c = wasm_bundle.path_hash_key_for_generation(43, store_dir=tmp_path)
    assert a == b and len(a) == 64
    assert a != c
    assert (tmp_path / ".path_hash_key.42").read_text(encoding="ascii").strip() == a


def test_wasm_plugin_config_carries_path_hash_key_and_appeal_base(monkeypatch):
    monkeypatch.setattr(wasm_bundle.config, "APPEAL_BASE_URL", "https://192.0.2.79:8443/")
    monkeypatch.setattr(wasm_bundle.config, "APPEAL_BYPASS_HOST", "192.0.2.79")
    monkeypatch.setattr(wasm_bundle.config, "SWG_DATA_IP", "192.0.2.79")
    payload = wasm_bundle.build_wasm_plugin_config_payload(
        version=9,
        suffix_bytes=b"SWGSUF1\0" + b"\x00" * 24,
        policy_generation=7,
        path_hash_key="ab" * 32,
    )
    assert payload["path_hash_key"] == "ab" * 32
    assert payload["appeal_base_url"] == "https://192.0.2.79:8443"
    # W3-R1 invariant: CONNECT :8443 hole still keys on data IP only.
    assert payload["appeal_tls_connect_ip"] == "192.0.2.79"
