"""Unit tests for envoy_compose_guard (no Docker)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.scripts.envoy_compose_guard import validate_envoy_service_volumes

FIXTURE_JSON = """
{
  "services": {
    "envoy-a": {
      "volumes": [
        {"type": "bind", "source": "/work/certs/envoy", "target": "/etc/envoy/certs", "read_only": true, "bind": {"create_host_path": true}},
        {"type": "bind", "source": "/work/config/generated/envoy-a.yaml", "target": "/etc/envoy/envoy.yaml", "read_only": true, "bind": {"create_host_path": true}}
      ]
    }
  }
}
"""


def test_validate_accepts_json_object_form() -> None:
    doc = json.loads(FIXTURE_JSON)
    vols = doc["services"]["envoy-a"]["volumes"]
    assert validate_envoy_service_volumes(vols, service="envoy-a", layout="fixture") == []


def test_validate_accepts_string_form() -> None:
    vols = ["./certs/envoy:/etc/envoy/certs:ro"]
    assert validate_envoy_service_volumes(vols, service="envoy") == []


def test_validate_rejects_whole_certs_dir() -> None:
    vols = ["./certs:/etc/envoy/certs:ro"]
    errs = validate_envoy_service_volumes(vols, service="envoy-a")
    assert any("whole certs" in e for e in errs)


def test_validate_rejects_ca_key_mount() -> None:
    vols = [
        "./certs/envoy:/etc/envoy/certs:ro",
        {"type": "bind", "source": "/work/certs/ca.key", "target": "/etc/envoy/certs/ca.key", "read_only": True},
    ]
    errs = validate_envoy_service_volumes(vols)
    assert any("ca.key" in e for e in errs)


@pytest.fixture
def live_compose_sample() -> dict | None:
    path = Path(__file__).parent / "fixtures" / "envoy_volumes_compose_sample.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def test_recorded_compose_sample_passes(live_compose_sample: dict | None) -> None:
    if live_compose_sample is None:
        pytest.skip("host-recorded compose sample not checked in")
    for name, svc in live_compose_sample.get("services", {}).items():
        if name not in {"envoy", "envoy-a", "envoy-b"}:
            continue
        errs = validate_envoy_service_volumes(svc.get("volumes") or [], service=name)
        assert errs == [], errs