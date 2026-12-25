"""W11 slice 4 round 1, D3: the security floor at save time, and the floor column of the list.

An allow or "open safely" (rbi) rule for a person or group cannot open a site behind the floor: a host on the
threat feed's host index (``ioc:domain:*``, ``phish/service.py``), a brand lookalike
(``policy/brand_lookalike.match_brand_lookalike``), a host in a floor category's list, or a floor category
itself (``policy/security_floor.SECURITY_FLOOR_CATEGORIES``). The save is 422 with
``{"code": "security_floor", "reason", "category"?, "brand"?, "message"}``. Block and monitor are kept. When the
floor cannot be read, an allow or rbi save is 503 with nothing written; a block save is unaffected. The list
marks each allow or rbi row with ``floor``: null, the hit, or ``{"checked": false}`` (never null) when the
sources cannot be read.
"""

from __future__ import annotations

import importlib

import pytest
import redis.exceptions

from sidecar.app import config as config_mod
from sidecar.app.redis_call import RedisCircuitOpenError, RedisUnavailableError
from sidecar.tests.identity_rules_env import (  # noqa: F401 - api is a fixture
    BASE,
    GROUP,
    api,
    body,
    category,
    host,
    in_category,
    stored_row,
    threat_feed,
)

LOOKALIKE = "paypa1.com"


def _floor():
    return importlib.import_module("sidecar.app.policy.security_floor")


def _create(api, **kw):
    return api.client.post(BASE, json=body(**kw))


def _detail(r) -> dict:
    d = r.json().get("detail")
    return d if isinstance(d, dict) else {"raw": d}


def _refused(r, reason: str, **extra) -> None:
    assert r.status_code == 422, r.text
    d = _detail(r)
    assert d["code"] == "security_floor" and d["reason"] == reason, d
    for k, v in extra.items():
        assert d[k] == v, d
    assert isinstance(d["message"], str) and d["message"]
    assert set(d) <= {"code", "reason", "category", "brand", "message"}


def test_the_floor_categories_and_reasons() -> None:
    floor = _floor()
    assert floor.SECURITY_FLOOR_CATEGORIES == frozenset({"malware", "phishing"})
    assert floor.FLOOR_REASONS == ("threat_feed", "brand_lookalike", "security_category")


# --- refused at save --------------------------------------------------------------------------------


@pytest.mark.parametrize("verdict", ["allow", "rbi"])
def test_an_opening_rule_on_a_threat_feed_host_is_refused(api, verdict: str) -> None:
    threat_feed(api.redis, "evil.example")
    _refused(_create(api, target=host("evil.example"), verdict=verdict), "threat_feed")
    _refused(_create(api, target=host("www.evil.example", True), verdict=verdict), "threat_feed")
    threat_feed(api.redis, "c2.example", attacker=True)
    _refused(_create(api, target=host("c2.example"), verdict=verdict), "threat_feed")
    assert api.mongo.rules.docs == {} and api.mongo.rev() == 0 and api.trail.rows == []


@pytest.mark.parametrize("verdict", ["allow", "rbi"])
def test_an_opening_rule_on_a_brand_lookalike_is_refused(api, verdict: str) -> None:
    _refused(_create(api, target=host(LOOKALIKE), verdict=verdict), "brand_lookalike", brand="paypal")
    assert _create(api, target=host("paypal.com"), verdict=verdict).status_code == 201


@pytest.mark.parametrize("verdict", ["allow", "rbi"])
def test_an_opening_rule_on_a_floor_category_or_a_host_in_one_is_refused(api, verdict: str) -> None:
    _refused(_create(api, target=category("phishing"), verdict=verdict), "security_category", category="phishing")
    _refused(_create(api, target=category("Malware"), verdict=verdict), "security_category", category="malware")
    in_category(api.redis, "malware", "dropper.example")
    _refused(
        _create(api, target=host("dropper.example"), verdict=verdict), "security_category", category="malware"
    )
    # A category outside the floor opens as asked.
    assert _create(api, target=category("gambling"), verdict=verdict).status_code == 201


@pytest.mark.parametrize("verdict", ["block", "monitor"])
def test_block_and_monitor_are_kept_on_floor_targets(api, verdict: str) -> None:
    threat_feed(api.redis, "evil.example")
    for target in (host("evil.example"), host(LOOKALIKE), category("phishing")):
        r = _create(api, target=target, verdict=verdict)
        assert r.status_code == 201, (target, r.text)
    assert len(api.mongo.rules.docs) == 3


def test_patch_into_an_opening_verdict_is_checked(api) -> None:
    threat_feed(api.redis, "evil.example")
    rule = _create(api, target=host("evil.example"), verdict="block").json()["rule"]
    _refused(api.client.patch(f"{BASE}/{rule['id']}", json={"rev": 1, "verdict": "allow"}), "threat_feed")
    ok = _create(api, target=host("fine.example"), verdict="allow").json()["rule"]
    _refused(
        api.client.patch(f"{BASE}/{ok['id']}", json={"rev": ok["rev"], "target": host(LOOKALIKE)}),
        "brand_lookalike",
        brand="paypal",
    )
    assert api.mongo.rules.docs[rule["id"]]["verdict"] == "block"
    assert api.mongo.rules.docs[ok["id"]]["target"]["value"] == "fine.example"
    assert api.trail.states("identity_rule.update") == []


def test_the_lookalike_floor_follows_its_switch(api, monkeypatch: pytest.MonkeyPatch) -> None:
    """Open question for the CTO: with BRAND_LOOKALIKE_ENABLED off the lookalike floor is off too."""
    monkeypatch.setattr(config_mod, "BRAND_LOOKALIKE_ENABLED", False)
    assert _create(api, target=host(LOOKALIKE), verdict="allow").status_code == 201


# --- floor unreadable -------------------------------------------------------------------------------


@pytest.mark.parametrize("verdict", ["allow", "rbi"])
def test_an_opening_rule_is_503_when_the_floor_cannot_be_read(api, verdict: str) -> None:
    api.redis_down()
    r = _create(api, target=host("fine.example"), verdict=verdict)
    assert r.status_code == 503, r.text
    assert _detail(r)["code"] == "floor_unreadable"
    assert api.mongo.rules.docs == {} and api.mongo.rev() == 0 and api.trail.rows == []


def test_an_opening_rule_is_503_with_no_redis_client(api, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import database as database_mod

    monkeypatch.setattr(database_mod, "redis_client", None)
    r = _create(api, target=host("fine.example"), verdict="allow")
    assert r.status_code == 503 and _detail(r)["code"] == "floor_unreadable"
    assert api.mongo.rules.docs == {}


@pytest.mark.parametrize("verdict", ["block", "monitor"])
def test_block_and_monitor_saves_are_unaffected_by_a_floor_outage(api, verdict: str) -> None:
    api.redis_down()
    r = _create(api, target=host("fine.example"), verdict=verdict)
    assert r.status_code == 201, r.text
    assert api.mongo.rev() == 1


def test_a_floor_category_needs_no_store_read(api) -> None:
    api.redis_down()
    _refused(_create(api, target=category("phishing"), verdict="allow"), "security_category", category="phishing")


def test_decision_time_threat_feed_reads_still_fail_open_as_before(monkeypatch: pytest.MonkeyPatch) -> None:
    """The strict read is the save check's; ``check_url`` keeps reading an outage as no hit (unchanged)."""
    import asyncio

    from sidecar.app import database as database_mod
    from sidecar.app.phish import service as phish_service
    from sidecar.tests.identity_rules_env import DownRedis, reset_breaker

    reset_breaker(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", None)
    assert asyncio.run(phish_service._ioc_domain_hit("evil.example")) is None
    with pytest.raises(RedisUnavailableError):
        asyncio.run(phish_service._ioc_domain_hit("evil.example", strict=True))
    monkeypatch.setattr(database_mod, "redis_client", DownRedis())
    with pytest.raises((redis.exceptions.ConnectionError, RedisCircuitOpenError)):
        asyncio.run(phish_service._ioc_domain_hit("evil.example", strict=True))


# --- the list ---------------------------------------------------------------------------------------


def _seed(api, docs) -> None:
    for d in docs:
        api.mongo.rules.docs[d["_id"]] = d


def test_the_list_marks_each_opening_row_with_its_floor(api) -> None:
    threat_feed(api.redis, "went-bad.example")  # listed after the rule was saved
    _seed(
        api,
        [
            stored_row(1, target=host("fine.example"), verdict="allow"),
            stored_row(2, target=host("went-bad.example"), verdict="rbi"),
            stored_row(3, target=category("phishing"), verdict="allow"),
            stored_row(4, target=host("went-bad.example"), verdict="block", subject=GROUP, scope="group"),
            stored_row(5, target=host(LOOKALIKE), verdict="allow"),
        ],
    )
    out = api.client.get(BASE).json()
    rows = {r["id"]: r for r in out["rules"]}
    assert out["floor_checked"] is True
    assert rows["ir_0000000000000001"]["floor"] is None
    assert rows["ir_0000000000000002"]["floor"] == {"reason": "threat_feed"}
    assert rows["ir_0000000000000003"]["floor"] == {"reason": "security_category", "category": "phishing"}
    assert "floor" not in rows["ir_0000000000000004"]
    assert rows["ir_0000000000000005"]["floor"] == {"reason": "brand_lookalike", "brand": "paypal"}


def test_the_list_never_shows_a_clear_floor_it_could_not_read(api) -> None:
    _seed(
        api,
        [
            stored_row(1, target=host("fine.example"), verdict="allow"),
            stored_row(2, target=host("other.example"), verdict="rbi"),
            stored_row(3, target=category("phishing"), verdict="allow"),
            stored_row(4, target=category("gambling"), verdict="allow"),
            stored_row(5, target=host("fine.example"), verdict="block"),
        ],
    )
    api.redis_down()
    r = api.client.get(BASE)
    assert r.status_code == 200, r.text
    out = r.json()
    rows = {x["id"]: x for x in out["rules"]}
    assert out["floor_checked"] is False
    assert rows["ir_0000000000000001"]["floor"] == {"checked": False}
    assert rows["ir_0000000000000002"]["floor"] == {"checked": False}
    # Category rows need no store: still computed.
    assert rows["ir_0000000000000003"]["floor"] == {"reason": "security_category", "category": "phishing"}
    assert rows["ir_0000000000000004"]["floor"] is None
    assert "floor" not in rows["ir_0000000000000005"]
    one = api.client.get(f"{BASE}/ir_0000000000000001").json()
    assert one["rule"]["floor"] == {"checked": False} and one["floor_checked"] is False


def test_a_row_whose_target_cannot_be_read_is_unchecked_not_clear(api) -> None:
    _seed(api, [stored_row(1, target={"kind": "host", "value": "bad host!"}, verdict="allow")])
    out = api.client.get(BASE).json()
    assert out["rules"][0]["floor"] == {"checked": False} and out["floor_checked"] is False
    assert "bad_target" in out["rules"][0]["malformed"]
