"""W9-4 ruling LITE (CTO): company sign-in is not available on the Lite pack.

The founder's rule: Lite is frozen ("freeze it, don't remove"), so W9-4 adds nothing to a Lite render
(no truststore, no shared host check in keycloak-init) and every layer refuses the broker up front
with one reason: "company sign-in is not available on Lite". The sidecar knows the pack from
``SWG_PACK`` (``licensing.entitlements.env_pack_id``, from ``compose/modules/sidecar-runtime-env.yml``).

- GET answers the one line and no settings;
- every change (PUT, Test, enable, disable, apply, delete) is 409 with that line, before the SSO
  check, the store or the host agent;
- the sign-in page offers no company button and no brokered role is granted, even if a provider was
  stored before;
- the Community pack (``SWG_PACK=community``, layout lite too) is not Lite.

Design: docs/design/w9-4-idp-broker.md §8.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from sidecar.app import admin_keycloak_broker as broker
from sidecar.app import config as config_mod
from sidecar.tests.test_w9_4_broker_routes import (  # noqa: F401 — box is a fixture
    ALIAS,
    BROKER,
    MUTATIONS,
    PUBLIC_STATE,
    FakeHostAgent,
    FakeNet,
    _call,
    _configured,
    box,
)

LITE = "company sign-in is not available on Lite"


def test_the_lite_sentence_is_one_constant() -> None:
    assert broker.LITE_DETAIL == LITE


@pytest.mark.parametrize("sso", [True, False], ids=["sso-on", "sso-off"])
def test_lite_get_is_the_one_line_and_no_settings(box, monkeypatch, sso) -> None:
    monkeypatch.setenv("SWG_PACK", "lite")
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", sso)
    r = box["client"].get(BROKER, headers=box["superadmin"])
    assert r.status_code == 200, r.text[:300]
    assert r.json() == {"lite": True, "available": False, "configured": False, "detail": LITE}
    assert FakeNet.calls == [] and FakeHostAgent.calls == []


@pytest.mark.parametrize("sso", [True, False], ids=["sso-on", "sso-off"])
@pytest.mark.parametrize("method,path", MUTATIONS, ids=[f"{m} {p}" for m, p in MUTATIONS])
def test_lite_changes_are_refused_before_anything(box, monkeypatch, method, path, sso) -> None:
    monkeypatch.setenv("SWG_PACK", "lite")
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", sso)
    r = _call(box["client"], box["superadmin"], method, path)
    assert r.status_code == 409, (method, path, r.status_code, r.text[:300])
    assert r.json()["detail"] == LITE
    assert FakeNet.calls == [] and FakeHostAgent.calls == []
    assert box["coll"].docs == {}


def test_a_provider_stored_before_gives_no_button_and_no_role_on_lite(box, monkeypatch) -> None:
    monkeypatch.delenv("SWG_PACK", raising=False)
    _configured(box, tested=True, enabled=True)
    before = box["client"].get(PUBLIC_STATE).json()
    assert before["enabled"] is True and before["authorize"], before  # the fixture is really on
    assert asyncio.run(broker.provider_enabled("global", ALIAS)) is True

    monkeypatch.setenv("SWG_PACK", "lite")
    calls = len(FakeHostAgent.calls)
    state = box["client"].get(PUBLIC_STATE).json()
    assert state["enabled"] is False and state["authorize"] is None and state["local_sign_in"] is True, state
    assert asyncio.run(broker.provider_enabled("global", ALIAS)) is False
    r = box["client"].get(BROKER, headers=box["superadmin"])
    assert r.json()["detail"] == LITE and "settings" not in r.json()
    assert len(FakeHostAgent.calls) == calls


def test_the_community_pack_is_not_lite(box, monkeypatch) -> None:
    monkeypatch.setenv("SWG_PACK", "community")
    r = box["client"].get(BROKER, headers=box["superadmin"])
    assert r.status_code == 200 and r.json().get("lite") is not True, r.text[:300]
    put = _call(box["client"], box["superadmin"], "PUT", BROKER)
    assert put.status_code == 200, put.text[:300]


def test_every_layer_says_the_same_line() -> None:
    """amastan-priv and the Go agent (stackenv) and the lab host agent refuse with the same words."""
    root = Path(__file__).resolve().parents[2]
    for rel in ("appliance-cli/internal/stackenv/keycloak_broker.go", "host-agent/swg_host_agent/broker_ops.py"):
        assert f'"{LITE}"' in (root / rel).read_text(encoding="utf-8"), rel
