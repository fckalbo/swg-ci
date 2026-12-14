import time

import pytest
from _support import CATALOGUE, FakeSidecar, closed_port_url

from ai_guard.defaults import BUILTIN_ACTIONS
from ai_guard.policy import EMPTY_POLICY, PolicyError, PolicyStore, policy_from_catalogue, policy_from_json
from ai_guard.sidecar_client import SidecarClient

TOKEN = "t" * 40
PATH = "/internal/ai-guard/policy"


def _row(**kw):
    return {"card_number": "block", "bank_account": "block", "national_id": "block", "secret_key": "block",
            "password": "block", "business_id": "warn", "classification": "warn", **kw}


V2 = {"version": "v2aaaaaaaaaa", "enabled": True, "cannot_check": "record", "body_cap_bytes": 1048576,
      "apps": [{"id": "claude", "class": "chat", "hosts": ["claude.ai"], "mode": "check", "fail_mode": "open",
                "warn_level": "block", "cannot_check": "record", "actions": {"classification": "allow"}}],
      "actions": {"chat": _row(card_number="warn"), "api": _row(), "coding": _row(), "mcp": _row()},
      "keywords": [{"id": "kw_0a1b2c3d", "phrases": ["projet atlas"], "action": "warn", "mode": "preview"}],
      "exceptions": [{"id": "ex_0a1b2c3d", "users": ["It.Admin"], "pcs": ["pc-it-01"], "reasons": ["classification"],
                      "expires_at": 1767225600.0}]}
V2_OTHER = {**V2, "version": "v2bbbbbbbbbb"}
PLAN1_SHAPE = {"version": "abc123def456", "enabled": True, "cannot_check": "block", "body_cap_bytes": 1048576,
               "apps": [{"id": "chatgpt", "class": "chat", "hosts": ["chatgpt.com"], "mode": "check", "fail_mode": "open"}]}


def sidecar_policy(**kw):
    body = {"version": "abc123def456", "enabled": True, "cannot_check": "block", "body_cap_bytes": 1048576,
            "apps": [{"id": "chatgpt", "class": "chat", "hosts": ["chatgpt.com", "*.chatgpt.com"], "mode": "check", "fail_mode": "open"},
                     {"id": "openai_api", "class": "api", "hosts": ["api.openai.com"], "mode": "check", "fail_mode": "closed"},
                     {"id": "copilot", "class": "chat", "hosts": ["copilot.microsoft.com"], "mode": "allow", "fail_mode": "open"}]}
    body.update(kw)
    return body


@pytest.fixture
def sidecar():
    s = FakeSidecar()
    yield s
    s.close()


@pytest.fixture(autouse=True)
def _catalogue(monkeypatch):
    monkeypatch.setenv("AI_GUARD_CATALOGUE_PATH", str(CATALOGUE))


def test_policy_from_the_sidecar_shape():
    p = policy_from_json(sidecar_policy())
    assert (p.version, p.cannot_check, p.body_cap_bytes) == ("abc123def456", "block", 1048576)
    assert p.apps["openai_api"].app_class == "api" and p.apps["openai_api"].fail_mode == "closed"
    assert p.apps["copilot"].mode == "allow" and set(p.apps) == {"chatgpt", "openai_api", "copilot"}


def test_bad_apps_are_skipped_and_bad_settings_fall_back_to_safe_values():
    apps = sidecar_policy()["apps"] + [{"id": "Bad App", "class": "chat", "mode": "check", "fail_mode": "open"},
                                       {"id": "x1", "class": "nope", "mode": "check", "fail_mode": "open"},
                                       {"id": "x2", "class": "chat", "fail_mode": "open"}, "not a dict"]
    p = policy_from_json(sidecar_policy(apps=apps, cannot_check="whatever", body_cap_bytes=True))
    assert set(p.apps) == {"chatgpt", "openai_api", "copilot"}
    assert p.cannot_check == "block" and p.body_cap_bytes == 1048576


@pytest.mark.parametrize("cap", [0, -1, "1048576", 64 * 1024 * 1024, None])
def test_body_cap_outside_the_range_uses_the_default(cap):
    assert policy_from_json(sidecar_policy(body_cap_bytes=cap)).body_cap_bytes == 1048576


def test_record_mode_is_kept():
    assert policy_from_json(sidecar_policy(cannot_check="record")).cannot_check == "record"


def test_disabled_policy_checks_nothing():
    assert policy_from_json(sidecar_policy(enabled=False)).apps == {}


@pytest.mark.parametrize("bad", [None, [], {"version": 3, "apps": []}, {"version": "x" * 65, "apps": []}, {"version": "v1", "apps": {}}])
def test_unusable_policy_is_refused(bad):
    with pytest.raises(PolicyError):
        policy_from_json(bad)


def test_catalogue_fallback():
    p = policy_from_catalogue(CATALOGUE)
    assert (p.version, p.cannot_check, p.body_cap_bytes) == ("file", "block", 1048576)
    assert p.apps["chatgpt"].mode == "check" and p.apps["chatgpt"].app_class == "chat"


def test_store_pulls_from_the_sidecar(sidecar):
    sidecar.policy = sidecar_policy()
    store = PolicyStore(SidecarClient(sidecar.url, TOKEN))
    assert store.refresh() is True and store.current().version == "abc123def456"
    assert sidecar.calls[0][0:2] == ("GET", PATH) and sidecar.calls[0][2]["x-swg-internal-token"] == TOKEN


def test_store_keeps_the_last_good_policy(sidecar):
    sidecar.policy = sidecar_policy()
    store = PolicyStore(SidecarClient(sidecar.url, TOKEN))
    store.refresh()
    sidecar.status[PATH] = 503
    assert store.refresh() is False and store.current().version == "abc123def456"
    sidecar.status.pop(PATH)
    sidecar.policy = {"version": 7}                     # an answer the guard cannot use
    assert store.refresh() is False and store.current().version == "abc123def456"


def test_store_falls_back_to_the_catalogue_file():
    store = PolicyStore(SidecarClient(closed_port_url(), TOKEN))
    store.refresh()
    assert store.current().version == "file" and "chatgpt" in store.current().apps


def test_sidecar_policy_replaces_the_file_policy(sidecar):
    sidecar.status[PATH] = 503
    store = PolicyStore(SidecarClient(sidecar.url, TOKEN))
    store.refresh()
    assert store.current().version == "file"
    sidecar.status.pop(PATH)
    sidecar.policy = sidecar_policy()
    store.refresh()
    assert store.current().version == "abc123def456"


def test_no_policy_and_no_file(monkeypatch, tmp_path):
    monkeypatch.setenv("AI_GUARD_CATALOGUE_PATH", str(tmp_path / "missing.yaml"))
    store = PolicyStore(SidecarClient(closed_port_url(), TOKEN))
    store.refresh()
    assert store.current() is EMPTY_POLICY and EMPTY_POLICY.apps == {}


def test_current_does_no_io(sidecar):
    sidecar.policy = sidecar_policy()
    store = PolicyStore(SidecarClient(sidecar.url, TOKEN))
    assert store.current() is EMPTY_POLICY and sidecar.calls == []


def test_store_refreshes_in_the_background(sidecar):
    sidecar.policy = sidecar_policy()
    store = PolicyStore(SidecarClient(sidecar.url, TOKEN), interval=0.05)
    store.start()                                       # first pull is synchronous
    try:
        assert store.current().version == "abc123def456"
        end = time.monotonic() + 5
        while len(sidecar.calls) < 3 and time.monotonic() < end:
            time.sleep(0.02)
        assert len(sidecar.calls) >= 3
    finally:
        store.close()
    assert not store.running


# ---- policy v2

def test_v2_fields_are_read():
    p = policy_from_json(V2)
    a = p.apps["claude"]
    assert (a.warn_level, a.cannot_check, dict(a.actions)) == ("block", "record", {"classification": "allow"})
    assert p.actions["chat"]["card_number"] == "warn" and p.actions["api"]["card_number"] == "block"
    assert p.keywords[0].mode == "preview" and p.keywords[0].phrases == ("projet atlas",)
    assert p.exceptions[0].users == {"it.admin"} and p.exceptions[0].pcs == {"pc-it-01"}
    assert p.exceptions[0].reasons == {"classification"} and p.exceptions[0].expires_at == 1767225600.0
    assert p.source == "sidecar"


def test_a_plan_1_policy_gets_the_builtin_defaults():
    pol = policy_from_json(PLAN1_SHAPE)
    assert pol.actions == BUILTIN_ACTIONS and pol.apps["chatgpt"].warn_level == "record"
    assert pol.keywords == () and pol.exceptions == () and pol.source == "sidecar"
    assert pol.apps["chatgpt"].cannot_check is None and dict(pol.apps["chatgpt"].actions) == {}


def test_bad_v2_cells_fall_back_to_builtin():
    p = policy_from_json({**V2, "actions": {"chat": {"card_number": "redact", "topic": "warn", "business_id": "block"}}})
    assert p.actions["chat"]["card_number"] == "block" and "topic" not in p.actions["chat"]
    assert p.actions["chat"]["business_id"] == "warn"            # block is not allowed for business_id
    assert p.actions["api"] == BUILTIN_ACTIONS["api"]            # a class the answer leaves out
    a = policy_from_json({**V2, "apps": [{**V2["apps"][0], "warn_level": "x", "cannot_check": "x",
                                          "actions": {"password": "redact", "topic": "allow", "secret_key": "allow"}}]}).apps["claude"]
    assert (a.warn_level, a.cannot_check, dict(a.actions)) == ("record", None, {"secret_key": "allow"})


def test_invalid_keywords_and_exceptions_are_skipped_and_counted_without_their_text(caplog):
    good_kw, good_ex = V2["keywords"][0], V2["exceptions"][0]
    bad_kw = [{**good_kw, "id": "k1", "action": "redact"}, {**good_kw, "id": "k2", "mode": "x"},
              {**good_kw, "id": "k3", "phrases": []}, {**good_kw, "id": "k4", "phrases": ["ok", 3]}, "x"]
    bad_ex = [{**good_ex, "id": "e1", "reasons": ["topic"]}, {**good_ex, "id": "e2", "users": ["a", 1]},
              {**good_ex, "id": "e3", "expires_at": "soon"}, {**good_ex, "id": "e4", "users": [], "pcs": []},
              {**good_ex, "id": "e5", "reasons": []}, "x"]
    with caplog.at_level("WARNING"):
        p = policy_from_json({**V2, "keywords": [good_kw, *bad_kw], "exceptions": [good_ex, *bad_ex]})
    assert [k.id for k in p.keywords] == ["kw_0a1b2c3d"] and [e.id for e in p.exceptions] == ["ex_0a1b2c3d"]
    text = caplog.text
    assert "5 keyword" in text and "6 exception" in text and "projet atlas" not in text and "it.admin" not in text.lower()


def test_module_off_checks_nothing_and_keeps_serving(sidecar):
    sidecar.status[PATH] = 409
    store = PolicyStore(SidecarClient(sidecar.url))
    store.refresh()
    assert store.current().source == "off" and store.current().apps == {} and store.has_policy


def test_module_off_replaces_a_good_policy_and_on_again_replaces_off(sidecar):
    sidecar.policy = sidecar_policy()
    store = PolicyStore(SidecarClient(sidecar.url))
    store.refresh()
    sidecar.status[PATH] = 409
    store.refresh()
    assert store.current().source == "off"
    sidecar.status.pop(PATH)
    store.refresh()
    assert store.current().source == "sidecar" and "chatgpt" in store.current().apps


def test_has_policy_is_false_only_before_any_policy(monkeypatch, tmp_path, sidecar):
    monkeypatch.setenv("AI_GUARD_CATALOGUE_PATH", str(tmp_path / "missing.yaml"))
    store = PolicyStore(SidecarClient(sidecar.url))
    assert not store.has_policy
    store.refresh()                                      # 503, no file
    assert store.current() is EMPTY_POLICY and EMPTY_POLICY.source == "none" and not store.has_policy
    sidecar.policy = sidecar_policy()
    store.refresh()
    assert store.has_policy


def test_a_file_policy_counts_as_a_policy():
    store = PolicyStore(SidecarClient(closed_port_url()))
    store.refresh()
    assert store.current().source == "file" and store.has_policy


def test_a_warm_store_keeps_its_policy_on_503_and_a_connection_error(sidecar):
    sidecar.policy = V2
    store = PolicyStore(SidecarClient(sidecar.url))
    store.refresh()
    sidecar.status[PATH] = 503
    assert store.refresh() is False and store.current().version == V2["version"]
    dead = PolicyStore(SidecarClient(closed_port_url()))
    dead._policy = store.current()
    assert dead.refresh() is False and dead.current().source == "sidecar"


def _wait_until(cond, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return cond()


def test_a_version_change_is_pulled_within_the_watch_interval(sidecar):
    sidecar.policy = V2
    seen = iter([V2["version"], V2["version"], V2_OTHER["version"]])
    store = PolicyStore(SidecarClient(sidecar.url), interval=3600, version_reader=lambda: next(seen, V2_OTHER["version"]),
                        watch=0.05)
    store.start()
    try:
        assert store.current().version == V2["version"]
        sidecar.policy = V2_OTHER
        assert _wait_until(lambda: store.current().version == V2_OTHER["version"], 1.0)
        n = len(sidecar.calls)
        time.sleep(0.3)
        assert len(sidecar.calls) == n                   # the version is the same now: nothing more is pulled
    finally:
        store.close()


def test_a_failed_pull_after_a_version_change_is_retried(sidecar):
    sidecar.policy = V2
    values = [V2["version"]]
    store = PolicyStore(SidecarClient(sidecar.url), interval=3600, version_reader=lambda: values[0], watch=0.05)
    store.start()
    try:
        sidecar.status[PATH] = 503
        values[0] = V2_OTHER["version"]
        time.sleep(0.2)
        assert store.current().version == V2["version"]  # kept
        sidecar.status.pop(PATH)
        sidecar.policy = V2_OTHER
        assert _wait_until(lambda: store.current().version == V2_OTHER["version"], 1.0)
    finally:
        store.close()


def test_a_pull_that_got_an_older_version_than_the_key_names_is_pulled_again(sidecar):
    """m1: the pull landed on a sidecar worker whose 5 s cache still held the older policy. It is not marked seen,
    so the next watch tick pulls again (not the 60 s refresh), and once the new version arrives nothing more is."""
    sidecar.policy = V2
    store = PolicyStore(SidecarClient(sidecar.url), interval=3600, version_reader=lambda: V2_OTHER["version"],
                        watch=0.05)
    store.start()
    try:
        assert store.current().version == V2["version"]  # the stale worker answered
        assert _wait_until(lambda: len(sidecar.calls) >= 3, 1.0)
        sidecar.policy = V2_OTHER                         # its cache expired: the new version
        assert _wait_until(lambda: store.current().version == V2_OTHER["version"], 1.0)
        time.sleep(0.1)
        n = len(sidecar.calls)
        time.sleep(0.3)
        assert len(sidecar.calls) == n
    finally:
        store.close()


def test_a_store_without_a_good_policy_retries_every_first_retry(sidecar, monkeypatch):
    import ai_guard.policy as pm
    monkeypatch.setattr(pm, "FIRST_RETRY_S", 0.05)
    sidecar.status[PATH] = 503
    store = PolicyStore(SidecarClient(sidecar.url), interval=3600, watch=0.05)
    store.start()
    try:
        assert store.current().source == "file"
        sidecar.status.pop(PATH)
        sidecar.policy = V2
        assert _wait_until(lambda: store.current().source == "sidecar", 1.0)
    finally:
        store.close()


def test_redis_version_reader_never_raises(monkeypatch):
    from ai_guard.policy import VERSION_KEY, redis_version_reader
    monkeypatch.delenv("AI_GUARD_REDIS_URL", raising=False)
    assert VERSION_KEY == "ai:policy:version" and redis_version_reader() is None
    read = redis_version_reader("redis://127.0.0.1:1/0")
    t0 = time.monotonic()
    assert read() is None and time.monotonic() - t0 < 1.0


def test_redis_version_reader_decodes_the_value():
    from ai_guard.policy import redis_version_reader

    class Fake:
        def __init__(self, v):
            self.v = v

        def get(self, key):
            assert key == "ai:policy:version"
            if isinstance(self.v, Exception):
                raise self.v
            return self.v
    assert redis_version_reader(client=Fake(b"abc"))() == "abc"
    assert redis_version_reader(client=Fake("abc"))() == "abc"
    assert redis_version_reader(client=Fake(None))() is None
    assert redis_version_reader(client=Fake(OSError("x")))() is None


def test_ids_that_the_sidecar_would_refuse_are_skipped_and_counted(caplog):
    good_kw, good_ex = V2["keywords"][0], V2["exceptions"][0]
    bad_kw = [{**good_kw, "id": i} for i in ("kw_0A1B2C3D", "kw_0a1b2c3", "ex_0a1b2c3d", "kw_0a1b2c3d0", "")]
    bad_ex = [{**good_ex, "id": i} for i in ("ex_0A1B2C3D", "ex_0a1b2c3", "kw_0a1b2c3d", "ex_0a1b2c3d\n", "x")]
    with caplog.at_level("WARNING"):
        p = policy_from_json({**V2, "keywords": [good_kw, *bad_kw], "exceptions": [good_ex, *bad_ex]})
    assert [k.id for k in p.keywords] == ["kw_0a1b2c3d"] and [e.id for e in p.exceptions] == ["ex_0a1b2c3d"]
    assert "5 keyword" in caplog.text and "5 exception" in caplog.text
