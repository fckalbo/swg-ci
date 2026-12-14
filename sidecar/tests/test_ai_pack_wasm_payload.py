"""The AI guard key in the Wasm plugin config and the :443 listener header removal."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

from sidecar.app import config as sidecar_config
from sidecar.app.ai_pack import catalogue, gate
from sidecar.app.edge_policy.wasm_bundle import build_wasm_plugin_config_payload
from sidecar.app.wasm_yaml_compact import compact_wasm_payload_for_envoy_yaml

ROOT = Path(__file__).resolve().parents[2]
OFF = {"enabled": False, "workers": 2, "apps": []}
ON = {"enabled": True, "workers": 2, "apps": [{"id": "chatgpt", "hosts": ["chatgpt.com"], "fail_mode": "open"}]}


def _boom(*_a, **_k):
    raise RuntimeError("catalogue is broken")


def test_payload_carries_the_guard_key(monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    p = build_wasm_plugin_config_payload(version=1, suffix_bytes=b"x")
    assert p["ai_guard"]["enabled"] is True and any(a["id"] == "chatgpt" for a in p["ai_guard"]["apps"])


def test_payload_guard_is_off_when_the_gate_is_closed(monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: False)
    assert build_wasm_plugin_config_payload(version=1, suffix_bytes=b"x")["ai_guard"] == OFF


def test_payload_survives_a_broken_catalogue(monkeypatch, caplog):
    monkeypatch.setattr(catalogue, "load_catalogue", _boom)
    with caplog.at_level("WARNING"):
        p = build_wasm_plugin_config_payload(version=1, suffix_bytes=b"x")
    assert p["ai_guard"] == OFF
    assert sum("ai_guard plugin config" in r.getMessage() for r in caplog.records) == 1


def test_payload_survives_a_broken_gate(monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", _boom)
    assert build_wasm_plugin_config_payload(version=1, suffix_bytes=b"x")["ai_guard"] == OFF


def test_key_survives_compaction():
    payload = {"policy_bundle": json.dumps({"suffix_b64": "eA==", "allow_exact_b64": "A" * 10}), "ai_guard": ON}
    assert compact_wasm_payload_for_envoy_yaml(payload)["ai_guard"] == ON


def _helper(monkeypatch, snapshot):
    """sidecar-helper.py as stack-prepare runs it in sidecar-a: ``app.*`` is the sidecar package."""
    import types

    spec = importlib.util.spec_from_file_location(
        "sidecar_helper_under_test", ROOT / "scripts/appliance/stack-prepare/sidecar-helper.py"
    )
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    monkeypatch.setattr(helper, "_snapshot", lambda: json.loads(json.dumps(snapshot)))
    import sidecar.app as app_pkg
    import sidecar.app.ai_pack as ai_pack_pkg

    monkeypatch.setitem(sys.modules, "app", app_pkg)
    monkeypatch.setitem(sys.modules, "app.ai_pack", ai_pack_pkg)
    monkeypatch.setitem(sys.modules, "app.ai_pack.catalogue", catalogue)
    monkeypatch.setitem(sys.modules, "app.ai_pack.gate", gate)
    monkeypatch.setitem(sys.modules, "app.jwt_tokens", types.SimpleNamespace(
        issue_classify_service_token=lambda expires_seconds: "a.b.c"))
    monkeypatch.setitem(sys.modules, "app.wasm_yaml_compact", sys.modules["sidecar.app.wasm_yaml_compact"])
    monkeypatch.setitem(sys.modules, "app.config", sidecar_config)
    return helper


def _modules(monkeypatch, pack, enabled):
    from sidecar.app.modules import registry_loader

    registry_loader.load_registry_raw.cache_clear()
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", pack)
    monkeypatch.setenv("SWG_MODULES_ENABLED", enabled)


def _wasm(helper, capsys):
    helper.mode_wasm(30)
    return json.loads(capsys.readouterr().out)


def test_stack_prepare_helper_keeps_the_snapshot_and_adds_the_jwt(monkeypatch, capsys):
    _modules(monkeypatch, "community", "core,ai-edge")
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="}), "ai_guard": OFF, "shadow": True})
    out = _wasm(helper, capsys)
    assert out["classify_jwt"] == "a.b.c" and out["shadow"] is True and out["ai_guard"] == OFF


def test_stack_prepare_helper_turns_the_guard_on_when_the_snapshot_is_stale(monkeypatch, capsys):
    """R47: the module was switched on after the snapshot was written (it still says off)."""
    _modules(monkeypatch, "community", "core,ai-edge,ai_guard")
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="}), "ai_guard": OFF})
    out = _wasm(helper, capsys)
    assert out["ai_guard"] == catalogue.guard_plugin_payload(catalogue.load_catalogue(), enabled=True)
    assert out["ai_guard"]["enabled"] is True and any(a["id"] == "chatgpt" for a in out["ai_guard"]["apps"])


def test_stack_prepare_helper_turns_the_guard_off_when_the_snapshot_is_stale(monkeypatch, capsys):
    """R47 mirror: the module was switched off; the snapshot still lists the guard."""
    _modules(monkeypatch, "community", "core,ai-edge")
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="}), "ai_guard": ON})
    assert _wasm(helper, capsys)["ai_guard"] == OFF


def test_stack_prepare_helper_never_turns_the_guard_on_for_lite(monkeypatch, capsys):
    _modules(monkeypatch, "lite", "core,ai_guard")
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="}), "ai_guard": ON})
    assert _wasm(helper, capsys)["ai_guard"] == OFF


def test_stack_prepare_helper_adds_the_key_to_an_old_snapshot(monkeypatch, capsys):
    _modules(monkeypatch, "community", "core,ai_guard")
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="})})
    assert _wasm(helper, capsys)["ai_guard"]["enabled"] is True


def _warnings(err):
    return [ln for ln in err.splitlines() if ln.startswith("sidecar-helper: WARN: ")]


def test_stack_prepare_helper_survives_a_missing_catalogue(monkeypatch, capsys, tmp_path):
    """R51: ordinary browsing never depends on the AI catalogue: the render goes on, guard off."""
    _modules(monkeypatch, "community", "core,ai-edge")
    monkeypatch.setenv("AI_GUARD_CATALOGUE_PATH", str(tmp_path / "missing.yaml"))
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="}), "ai_guard": ON})
    helper.mode_wasm(30)
    cap = capsys.readouterr()
    out = json.loads(cap.out)
    assert out["ai_guard"] == OFF and out["classify_jwt"] == "a.b.c"
    assert len(_warnings(cap.err)) == 1


def test_stack_prepare_helper_module_on_with_a_broken_catalogue_warns_and_leaves_the_guard_off(
        monkeypatch, capsys, tmp_path):
    _modules(monkeypatch, "community", "core,ai_guard")
    broken = tmp_path / "catalogue.yaml"
    broken.write_text("version: [1\n", encoding="utf-8")
    monkeypatch.setenv("AI_GUARD_CATALOGUE_PATH", str(broken))
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="}), "ai_guard": OFF})
    helper.mode_wasm(30)
    cap = capsys.readouterr()
    assert json.loads(cap.out)["ai_guard"] == OFF
    warns = _warnings(cap.err)
    assert len(warns) == 1 and "ai_guard left off" in warns[0] and "CatalogueError" in warns[0], cap.err


def test_stack_prepare_helper_survives_a_broken_payload_builder(monkeypatch, capsys):
    _modules(monkeypatch, "community", "core,ai_guard")
    monkeypatch.setattr(catalogue, "guard_plugin_payload", _boom)
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="}), "ai_guard": ON})
    helper.mode_wasm(30)
    cap = capsys.readouterr()
    assert json.loads(cap.out)["ai_guard"] == OFF
    assert len(_warnings(cap.err)) == 1 and "RuntimeError" in cap.err


def test_443_listener_removes_the_tag_headers():
    text = (ROOT / "sidecar/app/templates/listeners.yaml.j2").read_text()
    for h in ("x-amastan-ai-app", "x-amastan-ai-fail", "x-amastan-client-ip", "x-amastan-inspected", "x-amastan-bump",
              "x-amastan-drill", "amastan-drill"):
        assert f"- {h}\n" in text, h


def test_payload_follows_the_policy():
    from sidecar.app.ai_pack.policy_model import StoredPolicy
    from sidecar.app.ai_pack.policy_store import build_policy

    pol = build_policy(stored=StoredPolicy(apps={"deepseek": {"mode": "block"}, "poe": {"mode": "allow"},
                                                 "claude": {"fail_mode": "closed"}}))
    p = catalogue.guard_plugin_payload(catalogue.load_catalogue(), enabled=True, apps_policy=pol["apps"])
    ids = {a["id"]: a for a in p["apps"]}
    assert "deepseek" in ids and "poe" not in ids and ids["claude"]["fail_mode"] == "closed"


def test_payload_without_a_policy_is_the_catalogue_default():
    cat = catalogue.load_catalogue()
    p = catalogue.guard_plugin_payload(cat, enabled=True)
    assert {a["id"] for a in p["apps"]} == {a.id for a in cat.apps if a.mode == "check"}


# ---- Plan 5 Task 9: the leak-drill key (static Wasm config only)

DRILL_KEY = "0f" * 32       # test value (the brief's vector key), never a real key


def _drill_key(monkeypatch, value):
    monkeypatch.setattr(sidecar_config, "AI_DRILL_KEY", value, raising=False)
    monkeypatch.setenv("AI_DRILL_KEY", value)


def test_the_helper_carries_the_drill_key_through_compaction(monkeypatch, capsys):
    _modules(monkeypatch, "community", "core,ai_guard")
    snap = {"policy_bundle": json.dumps({"suffix_b64": "eA==", "block_exact_b64": "A" * 10}), "ai_guard": OFF}
    helper = _helper(monkeypatch, snap)
    _drill_key(monkeypatch, DRILL_KEY)
    helper.mode_wasm(30)
    cap = capsys.readouterr()
    out = json.loads(cap.out)
    assert out["ai_guard"]["enabled"] is True and out["ai_guard"]["drill_key"] == DRILL_KEY
    assert DRILL_KEY not in cap.err                          # never logged
    for bad in ("", "ab", DRILL_KEY[:63], DRILL_KEY + "0", "g" * 64, "0f" * 31 + "0 ", "0x" + "0f" * 31):
        _drill_key(monkeypatch, bad)
        assert "drill_key" not in _wasm(helper, capsys)["ai_guard"], bad


def test_the_helper_leaves_the_drill_key_out_while_the_guard_is_off(monkeypatch, capsys, tmp_path):
    _drill_key(monkeypatch, DRILL_KEY)
    _modules(monkeypatch, "community", "core,ai-edge")
    helper = _helper(monkeypatch, {"policy_bundle": json.dumps({"suffix_b64": "eA=="}), "ai_guard": ON})
    assert _wasm(helper, capsys)["ai_guard"] == OFF
    _modules(monkeypatch, "community", "core,ai_guard")         # module on, catalogue broken: guard off, no key
    monkeypatch.setenv("AI_GUARD_CATALOGUE_PATH", str(tmp_path / "missing.yaml"))
    helper.mode_wasm(30)
    cap = capsys.readouterr()
    assert json.loads(cap.out)["ai_guard"] == OFF and DRILL_KEY not in cap.err


def test_the_snapshot_payload_never_carries_the_drill_key(monkeypatch):
    """The snapshot is what the bundle refresh and the :443 listener serve: no drill key in it, ever."""
    _drill_key(monkeypatch, DRILL_KEY)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    p = build_wasm_plugin_config_payload(version=1, suffix_bytes=b"x")
    assert p["ai_guard"]["enabled"] is True and "drill_key" not in p["ai_guard"]
    assert DRILL_KEY not in json.dumps(p)
