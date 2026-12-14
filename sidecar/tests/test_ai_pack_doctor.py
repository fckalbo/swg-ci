"""Doctor rows for the AI guard: health and isolation, fed by the guard heartbeat."""

from __future__ import annotations

import json

import pytest

from sidecar.app import database
from sidecar.app.ai_pack import gate
from sidecar.app.honesty import routes

KEY = "swg:ai_guard:heartbeat"
NOW = 1764238500.0


class FakeR:
    def __init__(self, value=None, boom=False):
        self.value, self.boom = value, boom

    async def get(self, key):
        assert key == KEY
        if self.boom:
            raise RuntimeError("redis down")
        return self.value


def _beat(isolation, workers=2, serving=None):
    serving = workers if serving is None else serving
    return json.dumps({"workers": workers, "serving": serving, "policy_version": "abc123abc123", "isolation": isolation})


ISO_OK = {"ok": True, "checked_at": NOW, "failures": []}


async def _rows():
    return {s["id"]: s for s in await routes._probe_sensors()}


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    monkeypatch.setattr(routes, "_now", lambda: NOW + 10)


def _redis(monkeypatch, r):
    monkeypatch.setattr(database, "redis_client", r)


async def test_rows_absent_when_module_off(monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: False)
    _redis(monkeypatch, FakeR(_beat({"ok": True, "checked_at": 1.0, "failures": []})))
    assert not {"ai_guard_health", "ai_guard_isolation"} & set(await _rows())


async def test_healthy_and_isolated(on, monkeypatch):
    _redis(monkeypatch, FakeR(_beat({"ok": True, "checked_at": NOW, "failures": []})))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "ok"
    assert rows["ai_guard_health"]["detail"] == "AI guard is running."
    assert rows["ai_guard_isolation"]["status"] == "ok"
    assert rows["ai_guard_isolation"]["detail"] == (
        "AI guard cannot reach the internet: verified at 2025-11-27T10:15:00Z."
    )


async def test_no_heartbeat_is_down(on, monkeypatch):
    _redis(monkeypatch, FakeR(None))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "down"
    assert rows["ai_guard_health"]["detail"] == "AI guard is not running. AI tools are not being checked."
    assert rows["ai_guard_isolation"]["status"] == "unknown"


async def test_isolation_failure_is_shown(on, monkeypatch):
    iso = {"ok": False, "checked_at": NOW, "failures": ["proxy:envoy-a:80", "dns"]}
    _redis(monkeypatch, FakeR(_beat(iso)))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "ok"
    assert rows["ai_guard_isolation"]["status"] == "fail"
    assert rows["ai_guard_isolation"]["detail"] == (
        "AI guard isolation check failed: proxy:envoy-a:80, dns."
    )


async def test_not_checked_yet_is_unknown(on, monkeypatch):
    _redis(monkeypatch, FakeR(_beat({"ok": False, "checked_at": 0, "failures": ["not_checked"]})))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "ok"
    assert rows["ai_guard_isolation"]["status"] == "unknown"
    assert rows["ai_guard_isolation"]["detail"] == "AI guard isolation not checked yet."


@pytest.mark.parametrize("workers", [1, 2, 4])
async def test_all_workers_serving_is_ok(on, monkeypatch, workers):
    _redis(monkeypatch, FakeR(_beat(ISO_OK, workers=workers, serving=workers)))
    row = (await _rows())["ai_guard_health"]
    assert (row["status"], row["detail"]) == ("ok", "AI guard is running.")


@pytest.mark.parametrize("serving,workers", [(1, 2), (3, 4), (1, 4)])
async def test_some_workers_serving_is_degraded(on, monkeypatch, serving, workers):
    _redis(monkeypatch, FakeR(_beat(ISO_OK, workers=workers, serving=serving)))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "degraded"
    assert rows["ai_guard_health"]["detail"] == f"AI guard is running with {serving} of {workers} workers."
    assert rows["ai_guard_isolation"]["status"] == "ok"


@pytest.mark.parametrize("workers", [1, 2])
async def test_no_worker_serving_is_down(on, monkeypatch, workers):
    _redis(monkeypatch, FakeR(_beat(ISO_OK, workers=workers, serving=0)))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "down"
    assert rows["ai_guard_health"]["detail"] == "AI guard is not running. AI tools are not being checked."
    assert rows["ai_guard_isolation"]["status"] == "ok"      # the supervisor still reports its self-check


@pytest.mark.parametrize("raw", [
    b"not json", "[1,2]", '{"workers": 1}', '{"isolation": 5}',
    # a heartbeat without a usable serving count (or one that cannot be true) never shows "running"
    json.dumps({"workers": 2, "policy_version": "v", "isolation": ISO_OK}),
    json.dumps({"workers": 2, "serving": "2", "policy_version": "v", "isolation": ISO_OK}),
    json.dumps({"workers": 2, "serving": True, "policy_version": "v", "isolation": ISO_OK}),
    json.dumps({"workers": 2, "serving": 3, "policy_version": "v", "isolation": ISO_OK}),
    json.dumps({"workers": 0, "serving": 0, "policy_version": "v", "isolation": ISO_OK}),
])
async def test_malformed_heartbeat_is_down(on, monkeypatch, raw):
    _redis(monkeypatch, FakeR(raw))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "down"
    assert rows["ai_guard_isolation"]["status"] == "unknown"


async def test_redis_error_never_raises(on, monkeypatch):
    _redis(monkeypatch, FakeR(boom=True))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "down"
    assert rows["ai_guard_isolation"]["status"] == "unknown"


async def test_no_redis_client(on, monkeypatch):
    _redis(monkeypatch, None)
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "down"


async def test_ok_true_with_failures_is_fail(on, monkeypatch):
    _redis(monkeypatch, FakeR(_beat({"ok": True, "checked_at": NOW, "failures": ["dns"]})))
    row = (await _rows())["ai_guard_isolation"]
    assert row["status"] == "fail" and "dns" in row["detail"] and "verified" not in row["detail"]


@pytest.mark.parametrize("age", [1801, 100000])
async def test_stale_check_is_out_of_date(on, monkeypatch, age):
    monkeypatch.setattr(routes, "_now", lambda: NOW + age)
    _redis(monkeypatch, FakeR(_beat({"ok": True, "checked_at": NOW, "failures": []})))
    row = (await _rows())["ai_guard_isolation"]
    assert row["status"] == "unknown" and row["detail"] == "AI guard isolation check is out of date."


async def test_check_just_inside_age_limit_is_ok(on, monkeypatch):
    monkeypatch.setattr(routes, "_now", lambda: NOW + 1800)
    _redis(monkeypatch, FakeR(_beat({"ok": True, "checked_at": NOW, "failures": []})))
    assert (await _rows())["ai_guard_isolation"]["status"] == "ok"


async def test_future_check_is_out_of_date(on, monkeypatch):
    monkeypatch.setattr(routes, "_now", lambda: NOW - 301)
    _redis(monkeypatch, FakeR(_beat({"ok": True, "checked_at": NOW, "failures": []})))
    row = (await _rows())["ai_guard_isolation"]
    assert row["status"] == "unknown" and "out of date" in row["detail"]


async def test_small_clock_skew_is_ok(on, monkeypatch):
    monkeypatch.setattr(routes, "_now", lambda: NOW - 300)
    _redis(monkeypatch, FakeR(_beat({"ok": True, "checked_at": NOW, "failures": []})))
    assert (await _rows())["ai_guard_isolation"]["status"] == "ok"


# ---- M1: module on but the AI catalogue cannot be loaded. The render leaves the guard off Envoy's
# path (R51), so a running, heartbeating guard must not read as "running".

CATALOGUE_DOWN = "AI guard is off: the AI tool catalogue could not be loaded. AI tools are not being checked."


def _broken_catalogue(monkeypatch):
    from sidecar.app.ai_pack import catalogue

    def boom(*_a, **_k):
        raise catalogue.CatalogueError("catalogue 'x' is not valid YAML")

    monkeypatch.setattr(catalogue, "load_catalogue", boom)


async def test_broken_catalogue_with_a_healthy_guard_is_down(on, monkeypatch):
    _broken_catalogue(monkeypatch)
    _redis(monkeypatch, FakeR(_beat(ISO_OK)))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "down"
    assert rows["ai_guard_health"]["detail"] == CATALOGUE_DOWN
    assert rows["ai_guard_isolation"]["status"] == "ok"          # isolation stays as computed


async def test_broken_catalogue_without_a_heartbeat_says_why(on, monkeypatch):
    _broken_catalogue(monkeypatch)
    _redis(monkeypatch, FakeR(None))
    rows = await _rows()
    assert rows["ai_guard_health"]["status"] == "down"
    assert rows["ai_guard_health"]["detail"] == CATALOGUE_DOWN
    assert rows["ai_guard_isolation"]["status"] == "unknown"


async def test_catalogue_is_not_read_when_the_module_is_off(monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: False)
    _broken_catalogue(monkeypatch)
    _redis(monkeypatch, FakeR(_beat(ISO_OK)))
    assert not {"ai_guard_health", "ai_guard_isolation"} & set(await _rows())


async def test_the_shipped_catalogue_keeps_the_guard_running(on, monkeypatch):
    _redis(monkeypatch, FakeR(_beat(ISO_OK)))
    assert (await _rows())["ai_guard_health"]["detail"] == "AI guard is running."


# ---------------------------------------------------------------- Plan 5 task 11: cluster, policy, drill, chain, gap

import httpx  # noqa: E402

from sidecar.app import config  # noqa: E402
from sidecar.app.ai_pack import drill, envoy_admin, internal_routes, tasks  # noqa: E402
from sidecar.app.auth import Identity  # noqa: E402

CHANGED = NOW - 500.0


class KV:
    """A dict-backed Redis: get / set / incr / delete."""

    def __init__(self, data=None):
        self.kv = dict(data or {})

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.kv:
            return None
        self.kv[key] = value if isinstance(value, (bytes, str)) else str(value)
        return True

    async def incr(self, key):
        self.kv[key] = str(int(self.kv.get(key, 0)) + 1)
        return int(self.kv[key])

    async def delete(self, *keys):
        for k in keys:
            self.kv.pop(k, None)


def _fake_envoy(monkeypatch, hosts=(2, 2), gap=None):
    async def h():
        return hosts

    async def g():
        return gap

    monkeypatch.setattr(envoy_admin, "guard_cluster_hosts", h)
    monkeypatch.setattr(envoy_admin, "guard_gap_counters", g)


def _run(finished=NOW, **summary):
    s = {"sent": 20, "sensitive": 17, "caught": 17, "controls": 3, "leaked": 0, "route_failures": 0, "ok": True}
    s.update(summary)
    return {"id": "r1", "started_at": finished - 5, "finished_at": finished, "ok": s["ok"], "summary": s, "key_id": "k"}


def _fake_drill(monkeypatch, run=None, error=None):
    async def last():
        if run is None:
            return None
        return dict(run, **({"error": error} if error else {}))

    monkeypatch.setattr(drill, "last_run", last)


@pytest.fixture
def guard_on(monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    monkeypatch.setattr(routes, "_now", lambda: NOW + 10)
    r = KV({KEY: _beat(ISO_OK), "ai:policy:version": "abc123abc123", "ai:policy:changed_at": str(CHANGED),
           "ai:gap:read_at": str(NOW + 10 - 30)})
    monkeypatch.setattr(database, "redis_client", r)
    _fake_envoy(monkeypatch)
    _fake_drill(monkeypatch, _run())
    monkeypatch.setattr(database, "authenticated_collection", lambda name: GapColl())
    return r


class GapColl:
    async def find_one(self, flt, projection=None):
        return None


@pytest.mark.parametrize("hosts,status", [((2, 2), "ok"), ((1, 2), "degraded"), ((0, 2), "down"), ((0, 0), "down"), (None, "unknown")])
async def test_cluster_row(hosts, status, guard_on, monkeypatch):
    _fake_envoy(monkeypatch, hosts)
    row = (await _rows())["ai_guard_cluster"]
    assert row["status"] == status
    assert row["detail"] == {
        "ok": "Envoy reaches every AI guard worker (2 of 2).",
        "degraded": "Envoy reaches 1 of 2 AI guard workers.",
        "down": "Envoy cannot reach the AI guard. AI tools follow their fail mode.",
        "unknown": "Envoy's view of the AI guard is unavailable.",
    }[status]


async def test_the_current_policy_is_ok(guard_on):
    row = (await _rows())["ai_guard_policy"]
    assert (row["status"], row["detail"]) == ("ok", "The AI guard runs the current policy (abc123abc123).")


async def test_a_stale_policy_is_degraded_after_120_s(guard_on, monkeypatch):
    guard_on.kv["ai:policy:version"] = "newnewnewnew"
    guard_on.kv["ai:policy:changed_at"] = str(NOW + 10 - 100)           # 100 s ago: the guard may still be pulling
    assert (await _rows())["ai_guard_policy"]["status"] == "ok"
    guard_on.kv["ai:policy:changed_at"] = str(NOW + 10 - 121)
    row = (await _rows())["ai_guard_policy"]
    assert row["status"] == "degraded"
    assert row["detail"] == "The AI guard runs an older policy (abc123abc123); the current one is newnewnewnew."


@pytest.mark.parametrize("version", ["file", "none"])
async def test_a_file_policy_is_down(version, guard_on):
    guard_on.kv[KEY] = json.dumps({"workers": 2, "serving": 2, "policy_version": version, "isolation": ISO_OK})
    row = (await _rows())["ai_guard_policy"]
    assert row["status"] == "down"
    assert row["detail"] == "The AI guard has no policy from the appliance: admin rules are not applied."


async def test_drill_rows(guard_on, monkeypatch):
    when = "2025-11-27T10:15:00Z"
    _fake_drill(monkeypatch, _run(finished=NOW))
    r = (await _rows())["ai_guard_drill"]
    assert (r["status"], r["detail"]) == ("ok", f"Leak drill passed at {when}: 17 of 17 sensitive test prompts caught; "
                                                "3 harmless checks reached the drill check point.")
    _fake_drill(monkeypatch, _run(finished=NOW, leaked=2, route_failures=1, caught=17, ok=False))
    r = (await _rows())["ai_guard_drill"]
    assert (r["status"], r["detail"]) == (
        "fail", f"Leak drill failed at {when}: 2 test prompts got through, 1 route checks failed.")
    _fake_drill(monkeypatch, None)
    r = (await _rows())["ai_guard_drill"]
    assert (r["status"], r["detail"]) == ("unknown", "No leak drill yet.")
    _fake_drill(monkeypatch, _run(finished=NOW + 10 - 7201))
    r = (await _rows())["ai_guard_drill"]
    assert (r["status"], r["detail"]) == ("unknown", "The last leak drill is older than 2 hours.")


@pytest.mark.parametrize("error,summary,detail", [
    ("drill_key_missing", {}, "Leak drill could not run at {t}: the drill key is missing. Run Setup again on the "
                              "appliance console to create it."),
    ("drill_key_invalid", {}, "Leak drill could not run at {t}: the drill key is not valid."),
    ("drill_path_unverified", {},
     "Leak drill failed at {t}: test prompts did not reach the drill check point, so the path could not be checked."),
    (None, {"reason": "nothing_sent"}, "Leak drill at {t} sent nothing: no AI tool is set to check or block."),
    (None, {"reason": "nothing_inspected"},
     "Leak drill at {t} sent nothing: no AI tool set to check has its sites inspected."),
])
async def test_drill_reasons_have_their_own_copy(error, summary, detail, guard_on, monkeypatch):
    _fake_drill(monkeypatch, _run(finished=NOW, sent=0, caught=0, ok=False, **summary), error=error)
    r = (await _rows())["ai_guard_drill"]
    assert r["status"] == "fail"
    assert r["detail"] == detail.format(t="2025-11-27T10:15:00Z")


async def test_the_drill_error_reaches_the_row_from_last_run(monkeypatch):
    """last_run exposes the stored report's error (drill_key_missing has an empty summary otherwise)."""
    assert "error" in drill._brief({"_id": "x", "error": "drill_key_missing"})
    assert drill._brief({"_id": "x", "error": "drill_key_missing"})["error"] == "drill_key_missing"


async def test_a_failed_drill_turns_the_doctor_red(guard_on, monkeypatch):
    _fake_drill(monkeypatch, _run(finished=NOW, leaked=1, ok=False))
    body = await routes.honesty_status(principal=Identity(tenant_id="t", user_id="a", claims={}, roles=["auditor"]))
    assert "ai_guard_drill" in body["degraded_sensors"] and body["status"] == "degraded"


async def test_a_down_row_turns_the_doctor_red(guard_on, monkeypatch):
    _fake_envoy(monkeypatch, (0, 2))
    body = await routes.honesty_status(principal=Identity(tenant_id="t", user_id="a", claims={}, roles=["auditor"]))
    assert "ai_guard_cluster" in body["degraded_sensors"] and body["status"] == "degraded"


def _chain(**kw):
    s = {"ran_at": NOW, "ok": True, "rows": 42, "issues": [], "checkpoints": 1}
    s.update(kw)
    return json.dumps(s)


async def test_chain_rows(guard_on):
    when = "2025-11-27T10:15:00Z"
    r = (await _rows())["ai_guard_chain"]
    assert (r["status"], r["detail"]) == ("unknown", "AI event record not verified yet.")
    guard_on.kv["ai:chain:status"] = _chain()
    r = (await _rows())["ai_guard_chain"]
    assert (r["status"], r["detail"]) == ("ok", f"AI event record verified at {when} (42 events).")
    guard_on.kv["ai:chain:status"] = _chain(ok=False, issues=[{"seq": 7, "reason": "hash_mismatch"}])
    r = (await _rows())["ai_guard_chain"]
    assert (r["status"], r["detail"]) == (
        "fail", f"AI event record check failed at {when}: hash_mismatch at 7.")


async def test_refused_event_batches_fail_the_chain_row_over_an_ok_verify(guard_on):
    guard_on.kv["ai:chain:status"] = _chain()
    guard_on.kv["ai:events:refused"] = "3"
    guard_on.kv["ai:events:refused_since"] = str(NOW)
    r = (await _rows())["ai_guard_chain"]
    assert r["status"] == "fail"
    assert r["detail"] == "AI events are not being recorded: 3 event batches were refused since 2025-11-27T10:15:00Z."


async def test_gap_row(guard_on, monkeypatch):
    r = (await _rows())["ai_guard_gap"]
    assert (r["status"], r["detail"]) == ("ok", "No AI request passed unchecked today.")

    class Coll:
        async def find_one(self, flt, projection=None):
            assert flt == {"day": "2025-11-27", "app": "_envoy"}
            return {"passed_unchecked": 4}

    monkeypatch.setattr(database, "authenticated_collection", lambda name: Coll())
    r = (await _rows())["ai_guard_gap"]
    assert r["status"] == "degraded"
    assert r["detail"] == "4 AI requests passed unchecked today while the AI guard was not answering (fail-open)."


async def test_rows_absent_when_the_module_is_off(monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: False)
    _fake_envoy(monkeypatch)
    monkeypatch.setattr(database, "redis_client", KV({KEY: _beat(ISO_OK)}))
    assert not {r for r in await _rows() if r.startswith("ai_guard")}


# -- the gap counters: positive deltas, restart-safe

class UsageColl:
    def __init__(self):
        self.docs = {}

    async def update_one(self, flt, upd, upsert=False):
        d = self.docs.setdefault((flt["day"], flt["app"]), dict(flt))
        for k, v in upd["$inc"].items():
            d[k] = d.get(k, 0) + v


async def test_gap_deltas_survive_an_envoy_restart(monkeypatch):
    r, usage = KV(), UsageColl()
    monkeypatch.setattr(database, "redis_client", r)
    monkeypatch.setattr(database, "authenticated_collection", lambda name: usage)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    stats = {}

    async def g():
        return stats.get("v")

    monkeypatch.setattr(envoy_admin, "guard_gap_counters", g)
    stats["v"] = {"passed_unchecked": 5, "refused": 1}          # the first read is the baseline: books nothing
    assert await tasks.gap_step(NOW) is True and usage.docs == {}
    for passed, refused in [(8, 1), (2, 4)]:                   # 5 -> 8 -> 2 (Envoy restarted)
        stats["v"] = {"passed_unchecked": passed, "refused": refused}
        assert await tasks.gap_step(NOW) is True
    doc = usage.docs[("2025-11-27", "_envoy")]
    assert doc["passed_unchecked"] == 3 + 2
    assert doc["refused_guard_down"] == 0 + 3
    stats["v"] = None                                           # Envoy admin down: nothing moves
    assert await tasks.gap_step(NOW + 60) is False
    assert usage.docs[("2025-11-27", "_envoy")]["passed_unchecked"] == 5
    assert r.kv[tasks.GAP_READ_KEY] == str(NOW)                 # the failed read did not refresh the read time


async def test_the_gap_step_runs_only_while_the_module_is_available(monkeypatch):
    called = []

    async def g():
        called.append(1)
        return {"passed_unchecked": 1, "refused": 0}

    monkeypatch.setattr(envoy_admin, "guard_gap_counters", g)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: False)
    assert await tasks.gap_step(NOW) is False and not called


# -- envoy_admin: only the two reads, the configured address, a 1 s timeout

def _admin(monkeypatch, seen):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.extensions.get("timeout")))
        if request.url.path == "/clusters":
            return httpx.Response(200, json={"cluster_statuses": [
                {"name": "other", "host_statuses": []},
                {"name": "ai_guard_cluster", "host_statuses": [
                    {"health_status": {"eds_health_status": "HEALTHY"}},
                    {"health_status": {"eds_health_status": "HEALTHY", "failed_active_health_check": True}},
                    {"health_status": {"eds_health_status": "UNHEALTHY"}}]}]})
        if request.url.path == "/stats":
            return httpx.Response(200, json={"stats": [
                {"name": "http.a.ext_proc.ai_guard_open.failure_mode_allowed", "value": 3},
                {"name": "http.b.ext_proc.ai_guard_open.failure_mode_allowed", "value": 4},
                {"name": "http.a.ext_proc.ai_guard_closed.streams_failed", "value": 2},
                {"name": "http.a.ext_proc.ai_guard_open.streams_failed", "value": 99},
                {"name": "http.a.ext_proc.other.failure_mode_allowed", "value": 99}]})
        return httpx.Response(500)

    monkeypatch.setattr(envoy_admin, "_transport", httpx.MockTransport(handler))


async def test_envoy_admin_reads(monkeypatch):
    seen = []
    monkeypatch.setenv("DASHBOARD_ENVOY_A_ADMIN", "http://admin.test:9901")
    _admin(monkeypatch, seen)
    assert await envoy_admin.guard_cluster_hosts() == (1, 3)
    assert await envoy_admin.guard_gap_counters() == {"passed_unchecked": 7, "refused": 2}
    assert [u for u, _ in seen] == ["http://admin.test:9901/clusters?format=json", "http://admin.test:9901/stats?format=json"]
    assert all(t["read"] == 1.0 for _, t in seen)
    assert not any("config_dump" in u for u, _ in seen)


async def test_envoy_admin_errors_are_none(monkeypatch):
    def boom(request):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(envoy_admin, "_transport", httpx.MockTransport(boom))
    assert await envoy_admin.guard_cluster_hosts() is None
    assert await envoy_admin.guard_gap_counters() is None
    monkeypatch.setattr(envoy_admin, "_transport", httpx.MockTransport(lambda r: httpx.Response(200, json={"cluster_statuses": []})))
    assert await envoy_admin.guard_cluster_hosts() == (0, 0)      # the cluster is not there


async def test_chain_status_staleness(guard_on):
    now = NOW + 10          # routes._now() in the guard_on fixture
    guard_on.kv["ai:chain:status"] = _chain(ran_at=now - 25 * 3600)
    r = (await _rows())["ai_guard_chain"]
    assert r["status"] == "ok" and r["detail"].startswith("AI event record verified at ")
    guard_on.kv["ai:chain:status"] = _chain(ran_at=now - 27 * 3600)
    r = (await _rows())["ai_guard_chain"]
    assert (r["status"], r["detail"]) == ("unknown", "The last AI event record check is older than a day.")
    guard_on.kv["ai:chain:status"] = _chain(ran_at=now - 27 * 3600, ok=False, issues=[{"seq": 1, "reason": "x"}])
    assert (await _rows())["ai_guard_chain"]["status"] == "unknown"


@pytest.mark.parametrize("age_h", [1, 27])
async def test_refused_writes_fail_whatever_the_status_age(age_h, guard_on):
    guard_on.kv["ai:chain:status"] = _chain(ran_at=NOW + 10 - age_h * 3600)
    guard_on.kv["ai:events:refused"] = "2"
    guard_on.kv["ai:events:refused_since"] = str(NOW)
    r = (await _rows())["ai_guard_chain"]
    assert r["status"] == "fail" and r["detail"].startswith("AI events are not being recorded: 2 event batches")


# -- fix round 1

async def test_gap_row_is_unknown_without_a_recent_counter_read(guard_on, monkeypatch):
    unknown = "AI request counters are unavailable."
    del guard_on.kv["ai:gap:read_at"]
    r = (await _rows())["ai_guard_gap"]
    assert (r["status"], r["detail"]) == ("unknown", unknown)
    guard_on.kv["ai:gap:read_at"] = str(NOW + 10 - 301)
    assert (await _rows())["ai_guard_gap"]["status"] == "unknown"
    guard_on.kv["ai:gap:read_at"] = "garbage"
    assert (await _rows())["ai_guard_gap"]["status"] == "unknown"
    guard_on.kv["ai:gap:read_at"] = str(NOW + 10 - 299)
    assert (await _rows())["ai_guard_gap"]["status"] == "ok"


async def test_gap_step_records_the_read_time_even_without_new_counts(monkeypatch):
    r, usage = KV(), UsageColl()
    monkeypatch.setattr(database, "redis_client", r)
    monkeypatch.setattr(database, "authenticated_collection", lambda name: usage)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)

    async def g():
        return {"passed_unchecked": 0, "refused": 0}

    monkeypatch.setattr(envoy_admin, "guard_gap_counters", g)
    assert await tasks.gap_step(NOW) is True
    assert r.kv[tasks.GAP_READ_KEY] == str(NOW) and usage.docs == {}


async def test_the_first_read_after_the_module_was_off_is_a_new_baseline(monkeypatch):
    r, usage = KV(), UsageColl()
    monkeypatch.setattr(database, "redis_client", r)
    monkeypatch.setattr(database, "authenticated_collection", lambda name: usage)
    on = {"v": True}
    monkeypatch.setattr(gate, "ai_guard_available", lambda: on["v"])
    c = {"v": {"passed_unchecked": 5, "refused": 0}}

    async def g():
        return c["v"]

    monkeypatch.setattr(envoy_admin, "guard_gap_counters", g)
    await tasks.gap_step(NOW)
    c["v"] = {"passed_unchecked": 9, "refused": 0}
    await tasks.gap_step(NOW)
    assert usage.docs[("2025-11-27", "_envoy")]["passed_unchecked"] == 4
    on["v"] = False
    assert await tasks.gap_step(NOW) is False and tasks.GAP_LAST_KEY not in r.kv
    c["v"] = {"passed_unchecked": 400, "refused": 0}            # counted while the module was off
    on["v"] = True
    await tasks.gap_step(NOW)
    assert usage.docs[("2025-11-27", "_envoy")]["passed_unchecked"] == 4


@pytest.mark.parametrize("changed", [None, "garbage"])
async def test_a_policy_mismatch_without_a_usable_timestamp_is_degraded(changed, guard_on):
    guard_on.kv["ai:policy:version"] = "newnewnewnew"
    if changed is None:
        del guard_on.kv["ai:policy:changed_at"]
    else:
        guard_on.kv["ai:policy:changed_at"] = changed
    row = (await _rows())["ai_guard_policy"]
    assert row["status"] == "degraded"
    assert row["detail"] == "The AI guard runs an older policy (abc123abc123); the current one is newnewnewnew."


async def test_a_store_error_is_unknown_with_its_own_copy(guard_on, monkeypatch):
    async def boom():
        raise RuntimeError("mongo down")

    monkeypatch.setattr(drill, "last_run", boom)
    r = (await _rows())["ai_guard_drill"]
    assert (r["status"], r["detail"]) == ("unknown", "The last leak drill cannot be read right now.")

    class Bad(KV):
        async def get(self, key):
            if key == "ai:chain:status":
                raise RuntimeError("redis down")
            return await super().get(key)

    monkeypatch.setattr(database, "redis_client", Bad(guard_on.kv))
    r = (await _rows())["ai_guard_chain"]
    assert (r["status"], r["detail"]) == ("unknown", "The AI event record status cannot be read right now.")


@pytest.mark.parametrize("error", ["ca_unreadable", "drill_timeout", "RuntimeError"])
async def test_other_drill_errors_name_the_error(error, guard_on, monkeypatch):
    _fake_drill(monkeypatch, _run(finished=NOW, sent=0, caught=0, ok=False, reason="nothing_sent"), error=error)
    r = (await _rows())["ai_guard_drill"]
    assert (r["status"], r["detail"]) == ("fail", f"Leak drill failed at 2025-11-27T10:15:00Z: {error}.")
