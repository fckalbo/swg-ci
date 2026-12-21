"""W6F round 2 (P3 W6F-UPSTREAM-PROBE-TARGETS): the internet check's addresses are a console setting.

Round 1 read the check's addresses only from the environment (SWG_UPSTREAM_PROBE_TCP_TARGETS /
_DNS_NAME). A site whose firewall blocks the defaults (1.1.1.1 / 8.8.8.8 on 443) got a false
"Unreachable" and a false alert, and nobody could fix it from the console. Now:

* a superadmin sets the TCP addresses and the DNS name (``/admin/network/internet-check``, Redis
  ``swg:upstream_probe:settings``, every sidecar reads the same value); the console value overrides
  the environment, and with no console value the environment or the default applies as before;
* the same validation as the environment: public IPv4 addresses with a port only; a refused or empty
  list is refused on save, and a stored one that is empty or refused reads "Check not set up" (never
  green, as today);
* saving or resetting writes the admin trail (no trail, no change); a Test runs one check now and
  writes no state and no gauge (round 3: a Test is in the admin trail and rate limited, see
  test_w6f_r3_internet_check_hardening.py);
* the prober reads the value on every run; when Redis does not answer it keeps the last console value
  it used (from its state file), so a Redis outage does not bring the blocked defaults back;
* ``swg-admin`` has the same setting under its existing network group.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import upstream_probe as probe
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

REPO = Path(__file__).resolve().parents[2]
URL = "/admin/network/internet-check"
KEY = "swg:upstream_probe:settings"
CONSOLE = {"tcp_targets": ["9.9.9.9:443", "208.67.222.222:443"], "dns_name": "example.org"}


class _Redis(FakeRedis):
    def __init__(self, kv: dict | None = None) -> None:
        super().__init__()
        self.kv.update(kv or {})


class _DownRedis(FakeRedis):
    async def get(self, key):
        raise RedisConnectionError("Redis is not answering")

    async def set(self, key, value, *_a, **_k):
        raise RedisConnectionError("Redis is not answering")

    async def delete(self, *keys):
        raise RedisConnectionError("Redis is not answering")


class _BrokenTrail(MemColl):
    async def insert_one(self, doc, **_k):
        raise RuntimeError("admin trail store is down")


def _env(targets=(("8.8.4.4", 443),), dns_name="example.com", interval_s=30.0) -> probe.Settings:
    return probe.Settings(tcp_targets=tuple(targets), target_problems=(), dns_name=dns_name, interval_s=interval_s)


@pytest.fixture
def no_env(monkeypatch):
    for name in ("SWG_UPSTREAM_PROBE_TCP_TARGETS", "SWG_UPSTREAM_PROBE_DNS_NAME"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def state(tmp_path, monkeypatch) -> Path:
    path = tmp_path / "probe-state.json"
    monkeypatch.setattr(probe, "STATE_PATH", path)
    monkeypatch.setattr(probe, "LOCK_PATH", tmp_path / "probe.lock")
    return path


@pytest.fixture
def checks(monkeypatch):
    """No real network: record what was checked, answer "reachable"."""
    seen: dict[str, list] = {"tcp": [], "dns": []}

    async def fake_tcp(targets, timeout=probe.TCP_TIMEOUT_S):
        targets = list(targets)
        seen["tcp"].append(targets)
        if not targets:
            return probe.Check(None, "no outside address to check")
        return probe.Check(True, f"{targets[0][0]}:{targets[0][1]} took a connection")

    async def fake_dns(resolvers, name, timeout=probe.DNS_TIMEOUT_S):
        seen["dns"].append(name)
        return probe.Check(True, "a DNS server answered")

    monkeypatch.setattr(probe, "check_tcp", fake_tcp)
    monkeypatch.setattr(probe, "check_dns", fake_dns)
    monkeypatch.setattr(probe, "proxy_resolvers", lambda: [("10.9.8.7", 53)])
    return seen


# --- the probe: console value, same validation, never green when empty ------------------------------


def test_a_console_list_is_checked_like_the_environment_and_has_no_silent_default():
    targets, problems = probe.parse_tcp_target_list(["9.9.9.9:443", " 208.67.222.222:53 "])
    assert targets == [("9.9.9.9", 443), ("208.67.222.222", 53)] and problems == []
    # A customer's inside address, a name, an address without a port: refused, one problem each.
    targets, problems = probe.parse_tcp_target_list(["10.0.0.1:443", "intranet.example:443", "9.9.9.9"])
    assert targets == [] and len(problems) == 3
    # Empty is not "use the default": the console said nothing usable.
    targets, problems = probe.parse_tcp_target_list([])
    assert targets == [] and problems
    targets, problems = probe.parse_tcp_target_list(["", "  "])
    assert targets == [] and problems


def test_settings_from_a_console_value():
    s = probe.Settings.from_override(CONSOLE, interval_s=30.0)
    assert s.tcp_targets == (("9.9.9.9", 443), ("208.67.222.222", 443))
    assert s.dns_name == "example.org"
    assert s.source == "console"
    assert probe.Settings.from_env({}).source == "environment"
    empty = probe.Settings.from_override({"tcp_targets": [], "dns_name": "example.org"}, interval_s=30.0)
    assert empty.tcp_targets == () and empty.target_problems and empty.source == "console"
    no_name = probe.Settings.from_override({"tcp_targets": ["9.9.9.9:443"]}, interval_s=30.0)
    assert no_name.dns_name is None  # never the default behind the console's back


@pytest.mark.asyncio
async def test_the_console_value_overrides_the_environment(monkeypatch, state):
    monkeypatch.setattr(database_mod, "redis_client", _Redis({KEY: json.dumps(CONSOLE)}))
    s = await probe.load_settings(_env(), state_path=state)
    assert s.source == "console"
    assert s.tcp_targets == (("9.9.9.9", 443), ("208.67.222.222", 443)) and s.dns_name == "example.org"
    assert s.interval_s == 30.0


@pytest.mark.asyncio
async def test_without_a_console_value_the_environment_applies(monkeypatch, state):
    env = _env()
    monkeypatch.setattr(database_mod, "redis_client", _Redis())
    assert await probe.load_settings(env, state_path=state) == env
    monkeypatch.setattr(database_mod, "redis_client", None)
    assert await probe.load_settings(env, state_path=state) == env


@pytest.mark.asyncio
async def test_a_redis_outage_keeps_the_last_console_value(monkeypatch, state, checks):
    console = probe.Settings.from_override(CONSOLE, interval_s=30.0)
    await probe.probe_once(settings=console, state_path=state, now=1000.0)
    monkeypatch.setattr(database_mod, "redis_client", _DownRedis())
    s = await probe.load_settings(_env(), state_path=state)
    assert s.source == "console" and s.tcp_targets == console.tcp_targets and s.dns_name == "example.org"
    # Never had a console value: Redis down means the environment, as before.
    state.unlink()
    assert (await probe.load_settings(_env(), state_path=state)).source == "environment"


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [
    {"tcp_targets": [], "dns_name": "example.org"},
    {"tcp_targets": ["192.168.1.1:443", "172.16.0.9:443"], "dns_name": "example.org"},
])
async def test_an_empty_or_refused_console_list_reads_check_not_set_up(stored, monkeypatch, state, checks):
    monkeypatch.setattr(database_mod, "redis_client", _Redis({KEY: json.dumps(stored)}))
    s = await probe.load_settings(_env(), state_path=state)
    rec = await probe.probe_once(settings=s, state_path=state, now=1000.0)
    assert rec["state"] == "not_known"
    assert checks["tcp"] == [[]]  # nothing was connected to, the defaults were not used
    row = probe.health_row(state_path=state, now=1001.0)
    assert row["status"] == "unknown" and row["detail"] == "check_not_set_up"


@pytest.mark.asyncio
async def test_the_prober_follows_a_change_on_its_next_run(monkeypatch, state):
    rds = _Redis({KEY: json.dumps(CONSOLE)})
    monkeypatch.setattr(database_mod, "redis_client", rds)
    used: list[tuple] = []

    async def fake_probe_once(*, settings=None, **_kw):
        used.append(settings.tcp_targets)
        if len(used) == 1:
            rds.kv[KEY] = json.dumps({"tcp_targets": ["149.112.112.112:443"], "dns_name": "example.org"})
            return {}
        raise asyncio.CancelledError

    monkeypatch.setattr(probe, "probe_once", fake_probe_once)
    with pytest.raises(asyncio.CancelledError):
        await probe.run_forever(_env(interval_s=0.0))
    assert used == [(("9.9.9.9", 443), ("208.67.222.222", 443)), (("149.112.112.112", 443),)]


@pytest.mark.asyncio
async def test_the_state_says_where_the_addresses_came_from(state, checks):
    rec = await probe.probe_once(settings=probe.Settings.from_override(CONSOLE, interval_s=30.0), state_path=state)
    assert rec["source"] == "console" and rec["override"] == CONSOLE
    rec = await probe.probe_once(settings=_env(), state_path=state)
    assert rec["source"] == "environment" and "override" not in rec


# --- the console API: superadmin only, validated, in the admin trail ---------------------------------


@pytest.fixture
def api(monkeypatch, tmp_path, state, no_env):
    _patch_lifespan_deps(monkeypatch)
    rds = _Redis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    trail, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", trail)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)

    def headers(role: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {_mint_bearer(monkeypatch, tmp_path, roles=[role])}"}

    with TestClient(app_main.app) as client:
        yield client, headers, rds, trail


def _actions(trail: MemColl) -> list[tuple[str, str]]:
    return [(r.get("action"), (r.get("details") or {}).get("state")) for r in trail.rows]


def test_only_a_superadmin_reads_or_changes_the_setting(api):
    client, headers, rds, trail = api
    for role in ("admin", "auditor"):
        assert client.get(URL, headers=headers(role)).status_code == 403
        assert client.put(URL, json=CONSOLE, headers=headers(role)).status_code == 403
        assert client.delete(URL, headers=headers(role)).status_code == 403
        assert client.post(f"{URL}/test", json=CONSOLE, headers=headers(role)).status_code == 403
    assert KEY not in rds.kv and trail.rows == []


def test_with_nothing_set_the_default_is_shown(api):
    client, headers, _rds, _trail = api
    r = client.get(URL, headers=headers("superadmin"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "default"
    assert body["tcp_targets"] == ["1.1.1.1:443", "8.8.8.8:443"] and body["dns_name"] == "example.com"


def test_save_stores_the_value_and_writes_the_trail(api):
    client, headers, rds, trail = api
    r = client.put(URL, json=CONSOLE, headers=headers("superadmin"))
    assert r.status_code == 200, r.text
    assert r.json()["source"] == "console" and r.json()["tcp_targets"] == CONSOLE["tcp_targets"]
    stored = json.loads(rds.kv[KEY])
    assert stored["tcp_targets"] == CONSOLE["tcp_targets"] and stored["dns_name"] == "example.org"
    assert _actions(trail) == [("internet_check_set", "started"), ("internet_check_set", "completed")]
    details = trail.rows[-1]["details"]
    assert details["tcp_targets"] == CONSOLE["tcp_targets"] and details["dns_name"] == "example.org"
    got = client.get(URL, headers=headers("superadmin")).json()
    assert got["source"] == "console" and got["dns_name"] == "example.org"


@pytest.mark.parametrize("body,code", [
    ({"tcp_targets": ["10.0.0.1:443", "9.9.9.9:443"], "dns_name": "example.org"}, "targets_refused"),
    ({"tcp_targets": ["intranet.corp.example:443"], "dns_name": "example.org"}, "targets_refused"),
    ({"tcp_targets": [], "dns_name": "example.org"}, "targets_empty"),
    ({"tcp_targets": ["  "], "dns_name": "example.org"}, "targets_empty"),
    ({"tcp_targets": ["9.9.9.9:443"], "dns_name": "printer.local"}, "dns_name_refused"),
    ({"tcp_targets": ["9.9.9.9:443"], "dns_name": ""}, "dns_name_refused"),
])
def test_save_refuses_what_the_check_would_refuse(api, body, code):
    client, headers, rds, trail = api
    r = client.put(URL, json=body, headers=headers("superadmin"))
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["code"] == code
    if code == "targets_refused":
        assert r.json()["detail"]["refused"] and "9.9.9.9:443" not in r.json()["detail"]["refused"]
    assert KEY not in rds.kv and trail.rows == []


def test_no_trail_no_change(api, monkeypatch):
    client, headers, rds, _trail = api
    monkeypatch.setattr(database_mod, "admin_audit_collection", _BrokenTrail())
    r = client.put(URL, json=CONSOLE, headers=headers("superadmin"))
    assert r.status_code == 503
    assert KEY not in rds.kv


def test_reset_goes_back_to_the_environment_and_writes_the_trail(api, monkeypatch):
    client, headers, rds, trail = api
    assert client.put(URL, json=CONSOLE, headers=headers("superadmin")).status_code == 200
    monkeypatch.setenv("SWG_UPSTREAM_PROBE_TCP_TARGETS", "8.8.4.4:443")
    r = client.delete(URL, headers=headers("superadmin"))
    assert r.status_code == 200, r.text
    assert KEY not in rds.kv
    assert r.json()["source"] == "environment" and r.json()["tcp_targets"] == ["8.8.4.4:443"]
    assert _actions(trail)[-2:] == [("internet_check_reset", "started"), ("internet_check_reset", "completed")]


def test_store_down_is_said_not_hidden(api, monkeypatch):
    client, headers, rds, _trail = api
    monkeypatch.setattr(database_mod, "redis_client", _DownRedis())
    try:
        assert client.get(URL, headers=headers("superadmin")).status_code == 503
        assert client.put(URL, json=CONSOLE, headers=headers("superadmin")).status_code == 503
    finally:
        monkeypatch.setattr(database_mod, "redis_client", rds)  # the app's shutdown still talks to Redis


def test_the_test_button_checks_the_typed_value_now_and_changes_nothing(api, checks, state):
    client, headers, rds, trail = api
    typed = {"tcp_targets": ["149.112.112.112:443"], "dns_name": "example.net"}
    r = client.post(f"{URL}/test", json=typed, headers=headers("superadmin"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["state"] == "reachable" and body["tcp"]["ok"] is True and body["dns"]["ok"] is True
    assert checks["tcp"] == [[("149.112.112.112", 443)]] and checks["dns"] == ["example.net"]
    assert not state.exists()  # the Health row is the prober's, not the button's
    assert KEY not in rds.kv
    assert {a for a, _state in _actions(trail)} == {"internet_check_test"}  # round 3: in the trail


def test_the_test_button_without_a_value_checks_the_saved_one(api, checks):
    client, headers, _rds, _trail = api
    assert client.put(URL, json=CONSOLE, headers=headers("superadmin")).status_code == 200
    r = client.post(f"{URL}/test", json={}, headers=headers("superadmin"))
    assert r.status_code == 200, r.text
    assert checks["tcp"][-1] == [("9.9.9.9", 443), ("208.67.222.222", 443)] and checks["dns"][-1] == "example.org"


def test_the_test_button_refuses_what_save_refuses(api, checks):
    client, headers, _rds, _trail = api
    r = client.post(f"{URL}/test", json={"tcp_targets": ["127.0.0.1:22"]}, headers=headers("superadmin"))
    assert r.status_code == 422 and r.json()["detail"]["code"] == "targets_refused"
    assert checks["tcp"] == []  # nothing inside the network is ever connected to


# --- swg-admin: the same setting in its existing network group --------------------------------------


def _cli():
    spec = importlib.util.spec_from_file_location("swg_admin_cli_internet_check", REPO / "scripts/ops/swg-admin.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_swg_admin_network_internet_check(monkeypatch):
    mod = _cli()
    calls: list[tuple] = []

    def fake_call(method, path, *, body=None, query=None, auth=True, roles=None, timeout=30.0):
        calls.append((method, path, body, roles))
        return 0

    monkeypatch.setattr(mod, "_json_call_with_roles", fake_call)
    assert mod.main(["show", "network", "internet-check"]) == 0
    assert mod.main([
        "configure", "network", "internet-check", "set",
        "--targets", "9.9.9.9:443", "208.67.222.222:443", "--dns-name", "example.org",
    ]) == 0
    assert mod.main(["configure", "network", "internet-check", "reset"]) == 0
    assert calls == [
        ("GET", URL, None, "superadmin"),
        ("PUT", URL, {"tcp_targets": ["9.9.9.9:443", "208.67.222.222:443"], "dns_name": "example.org"}, "superadmin"),
        ("DELETE", URL, None, "superadmin"),
    ]  # "test": see test_w6f_r3_internet_check_hardening.py (round 3: refusals in plain words)
    parser = mod.build_parser()
    with pytest.raises(SystemExit):  # saving needs both the addresses and the name
        parser.parse_args(["configure", "network", "internet-check", "set", "--targets", "9.9.9.9:443"])
