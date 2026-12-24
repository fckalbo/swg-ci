"""W9-4 ruling LITE (CTO): the lab host agent refuses company sign-in on Lite, up front.

Lite is frozen, so its compose render has no truststore and no shared host check for keycloak-init.
When this box's stored ``SWG_COMPOSE_CMD`` (``/etc/amastan/runtime.env``) carries the Lite pack file
``compose/packs/lite-pack.yml``, apply and Test answer the one reason "company sign-in is not
available on Lite" without staging a file or running ``amastan-priv``. Same rule and words as the
packed appliance's agent (internal/agent/broker.go) and amastan-priv.

Design: docs/design/w9-4-idp-broker.md §8.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from test_w9_4_broker_apply_ops import REQUEST, _fake_priv, _ops

LITE = "company sign-in is not available on Lite"
LITE_CMD = (
    "docker compose -p amastan-community -f docker-compose.yml -f compose/layout/standard.yml "
    "-f compose/layout/lite.yml -f compose/packs/lite-pack.yml --profile appliance --profile sso "
    "-f compose/packs/lite-ml-pin.yml"
)
COMMUNITY_CMD = (
    "docker compose -p amastan-community -f docker-compose.yml -f compose/layout/standard.yml "
    "-f compose/layout/lite.yml -f compose/packs/community-pack.yml -f compose/modules/keycloak-broker.yml "
    "--profile appliance --profile sso"
)


def _runtime_env(tmp_path: Path, monkeypatch, cmd: str) -> None:
    env = tmp_path / "runtime.env"
    env.write_text(f'SWG_MGMT_IP=192.0.2.10\nSWG_COMPOSE_CMD="{cmd}"\n', encoding="utf-8")
    monkeypatch.setattr(_ops(), "RUNTIME_ENV", env)


def _test_request() -> dict:
    req = {**REQUEST, "settings": dict(REQUEST["settings"])}
    req["settings"].pop("client_secret")
    return req


def test_the_runtime_env_is_the_appliance_file() -> None:
    assert _ops().RUNTIME_ENV == Path("/etc/amastan/runtime.env")


@pytest.mark.parametrize("verb", ["apply", "test"])
def test_lite_is_refused_before_anything_is_staged_or_run(tmp_path: Path, monkeypatch, verb) -> None:
    ops = _ops()
    script, log = _fake_priv(tmp_path, ok=True)
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    _runtime_env(tmp_path, monkeypatch, LITE_CMD)
    staging = tmp_path / "keycloak-broker"
    if verb == "apply":
        out = ops.run_broker_apply(REQUEST, staging_dir=staging)
        assert out == {"state": "failed", "revision": 3, "detail": LITE}
    else:
        out = ops.run_broker_test(_test_request(), staging_dir=staging)
        assert out == {"state": "failed", "ok": False, "revision": 3, "detail": LITE}
    assert not (log / "argv").exists(), "amastan-priv ran on Lite"
    assert not staging.exists(), "a request was staged on Lite"


@pytest.mark.parametrize("content", [None, "", f'SWG_COMPOSE_CMD="{COMMUNITY_CMD}"\n'], ids=["no-file", "empty", "community"])
def test_not_lite_goes_on_to_amastan_priv(tmp_path: Path, monkeypatch, content) -> None:
    """Only a stored Lite argv refuses here; amastan-priv re-checks the argv it runs."""
    ops = _ops()
    script, log = _fake_priv(tmp_path, ok=True)
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    env = tmp_path / "runtime.env"
    if content is not None:
        env.write_text(content, encoding="utf-8")
    monkeypatch.setattr(ops, "RUNTIME_ENV", env)
    out = ops.run_broker_apply(REQUEST, staging_dir=tmp_path / "keycloak-broker")
    assert out["state"] == "applied", out
    assert (log / "argv").read_text().split("\n")[0] == "keycloak-broker-apply"
