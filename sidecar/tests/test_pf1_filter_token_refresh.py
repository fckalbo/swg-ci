"""W2 proof finding: the filter's edge decision batches are answered 401 on a real box.

The filter's identity (``sub=envoy-wasm``, ``aud=swg-classify``) reaches Envoy in two files:

* the static Envoy config (the plain-HTTP and inspected listeners): a token stack-prepare mints
  for a year;
* ``listeners.yaml`` (the :443 listener, delivered to Envoy by file): the sidecar's short-lived
  runtime token, copied from ``wasm_plugin_config.json`` of the policy snapshot.

Each of the two filter configs sends decision batches with its own token. The runtime token
was only re-minted when a policy snapshot was rebuilt, and the leader's snapshot loop skips the
rebuild when the allow and block lists did not change. On an appliance whose lists are quiet,
the token in ``listeners.yaml`` ran out 15 minutes after the last change and every batch that
filter config sent was refused ("Expired jwt_token"), so those decisions never reached
Activity. Not the account check of the scrape token: plain expiry.

These tests drive the real pieces: ``build_edge_policy_snapshot`` (the leader loop's body),
``write_wasm_plugin_config``, the listeners render the stack-prepare helper uses, the listeners
patch, and ``POST /audit/edge-decisions`` behind ``require_envoy_wasm_identity``. Time is moved
by a clock offset on the minting and freshness modules; the token check of the route runs on
the real clock, so the timelines below end "now". No assertion shows a token or a file that
holds one.
"""

from __future__ import annotations

import base64
import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_network
from sidecar.app import classify_service_token as cst
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import jwt_tokens
from sidecar.app import main as app_main
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app import auth as auth_mod
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH
from sidecar.tests.test_admin_network_listeners_guard import GUARD
from sidecar.tests.test_edge_policy_version import FakeRedis as SnapshotRedis
from sidecar.tests.test_logs_api import _patch_lifespan_deps

# What the appliance compose files give the control sidecars (EDGE_POLICY_SNAPSHOT_SECONDS).
LOOP_SECONDS = 600
# Envoy keeps a replaced filter config in use while it drains the old filter chain
# (--drain-time-s, 600 s by default; the appliance does not change it).
ENVOY_DRAIN_SECONDS = 600


class FakeRedis(SnapshotRedis):
    """The snapshot builder's in-memory Redis; the app's shutdown closes its client."""

    async def aclose(self) -> None:
        return None


@pytest.fixture(autouse=True)
def _signing_keys(monkeypatch: pytest.MonkeyPatch):
    """The repository's example key pair, for minting and for the route's check."""
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(RSA_PRIVATE_KEY_PATH))
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(RSA_PUBLIC_KEY_PATH))
    jwt_tokens._load_jwt_private_key.cache_clear()
    auth_mod._read_jwt_public_pem.cache_clear()
    yield
    jwt_tokens._load_jwt_private_key.cache_clear()
    auth_mod._read_jwt_public_pem.cache_clear()


class Clock:
    """Wall clock plus an offset, for the modules that mint the token and judge its freshness."""

    def __init__(self) -> None:
        self.offset = 0.0

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        clock = self

        class _Shifted(datetime):
            @classmethod
            def now(cls, tz=None):  # noqa: ANN001
                return datetime.now(tz) + timedelta(seconds=clock.offset)

        monkeypatch.setattr(jwt_tokens, "datetime", _Shifted)
        monkeypatch.setattr(cst, "datetime", _Shifted)

    def now(self) -> float:
        return time.time() + self.offset


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A control sidecar of an appliance: policy dir, listeners.yaml, the leader loop's settings."""
    policy = tmp_path / "policy"
    listeners = tmp_path / "dynamic" / "listeners.yaml"
    listeners.parent.mkdir()
    guard = tmp_path / "dynamic" / "proxy-dns.json"
    guard.write_text(json.dumps(GUARD), encoding="utf-8")
    monkeypatch.setattr(admin_network, "PROXY_GUARD_FILE", guard)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(policy))
    monkeypatch.setattr(config_mod, "EDGE_POLICY_EXACT_MAX", 10)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_BITS", 4096)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_BLOOM_HASHES", 5)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_AUTO_PATCH_WASM", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_PATCH_SCRIPT", "")
    monkeypatch.setattr(config_mod, "EDGE_POLICY_SNAPSHOT_SECONDS", LOOP_SECONDS)
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(listeners))
    monkeypatch.setattr(config_mod, "ENVOY_YAML_PATH", "")
    redis = FakeRedis(allow={"good.test"}, block={"bad.test"})
    monkeypatch.setattr(database_mod, "redis_client", redis)
    clock = Clock()
    clock.install(monkeypatch)
    return clock, redis, policy, listeners


def _token_in(path: Path) -> str:
    """The classify token a file hands the filter (listeners.yaml or wasm_plugin_config.json)."""
    found = re.findall(r'"classify_jwt":\s*"([^"]*)"', path.read_text(encoding="utf-8"))
    assert len(found) == 1, f"{path.name}: {len(found)} classify_jwt values"
    return found[0]


def _claims(token: str) -> dict:
    seg = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


async def _first_start(listeners: Path) -> None:
    """What a stack start does: the first policy snapshot, then the listeners file from it
    (stack-prepare's ``sidecar-helper.py listeners``)."""
    built = await sb.build_edge_policy_snapshot("global")
    assert built.get("version"), built
    admin_network._write_listeners_file_sync(admin_network._render_listeners_yaml([]), listeners)


def _post_batch(token: str):
    """One decision batch as the filter sends it (token in the body and as Bearer)."""
    with TestClient(app_main.app) as client:
        return client.post(
            "/audit/edge-decisions",
            json={"jwt_token": token, "records": []},
            headers={"Authorization": f"Bearer {token}"},
        )


async def test_decision_batches_are_accepted_long_after_the_last_policy_change(box, monkeypatch) -> None:
    """The proof box: first start, then 45 quiet minutes (the leader loop runs every 10, the
    lists do not change). The filter config in listeners.yaml must still hold a token the
    sidecar accepts. Before the fix: 401 "Expired jwt_token", as from minute 15 on the box."""
    clock, _redis, policy, listeners = box
    _patch_lifespan_deps(monkeypatch)
    clock.offset = -45 * 60
    await _first_start(listeners)
    first = _token_in(listeners)
    assert _claims(first)["sub"] == "envoy-wasm" and _claims(first)["aud"] == "swg-classify"
    same = first == _token_in(policy / "wasm_plugin_config.json")
    assert same, "listeners.yaml and wasm_plugin_config.json hold different tokens"

    for minutes_ago in (35, 25, 15, 5):
        clock.offset = -minutes_ago * 60
        loop = await sb.build_edge_policy_snapshot("global")
        assert loop.get("reason") == "content_unchanged", loop

    clock.offset = 0
    r = _post_batch(_token_in(listeners))
    assert r.status_code == 200, f"decision batch with the token in listeners.yaml: {r.status_code} {r.text}"
    assert r.json().get("ok") is True


async def test_the_token_in_listeners_yaml_never_runs_out_between_two_loops(box) -> None:
    """Two days of an unchanged policy, loop by loop. At every moment the token Envoy would read
    from listeners.yaml must outlast the next loop plus Envoy's drain time: a filter config that
    is replaced at the next loop stays in use until the old filter chain has drained, and an
    Envoy that restarts between two loops starts from this file."""
    clock, _redis, policy, listeners = box
    loops = (2 * 86400) // LOOP_SECONDS
    clock.offset = -loops * LOOP_SECONDS
    await _first_start(listeners)
    rewrites = 0
    for _ in range(loops):
        clock.offset += LOOP_SECONDS
        before = _token_in(listeners)
        left = _claims(before)["exp"] - clock.now()
        assert left >= ENVOY_DRAIN_SECONDS, (
            f"{int(-clock.offset)} s before the end: the token in listeners.yaml has {int(left)} s left "
            f"when the loop runs; a filter config replaced now is in use for {ENVOY_DRAIN_SECONDS} s more"
        )
        loop = await sb.build_edge_policy_snapshot("global")
        assert loop.get("reason") == "content_unchanged", loop
        after = _token_in(listeners)
        same = after == _token_in(policy / "wasm_plugin_config.json")
        assert same, "listeners.yaml and wasm_plugin_config.json hold different tokens"
        if after != before:
            rewrites += 1
            assert _claims(after)["exp"] > _claims(before)["exp"]
    # Renewed, and not at every loop: each rewrite makes Envoy rebuild the :443 filter chain.
    assert 1 <= rewrites <= loops // 2, f"{rewrites} rewrites of listeners.yaml in {loops} loops"
    assert clock.offset == 0
    assert _claims(_token_in(listeners))["exp"] - time.time() >= ENVOY_DRAIN_SECONDS


async def test_a_loop_that_keeps_the_token_does_not_touch_listeners_yaml(box) -> None:
    """No rewrite, no reload: while the token is good the file Envoy watches is left alone."""
    clock, _redis, _policy, listeners = box
    clock.offset = -LOOP_SECONDS
    await _first_start(listeners)
    stat_before, text_before = listeners.stat(), listeners.read_text(encoding="utf-8")
    clock.offset = 0
    loop = await sb.build_edge_policy_snapshot("global")
    assert loop.get("reason") == "content_unchanged", loop
    untouched = listeners.read_text(encoding="utf-8") == text_before
    assert untouched, "a loop with a good token rewrote listeners.yaml"
    assert (listeners.stat().st_ino, listeners.stat().st_mtime_ns) == (stat_before.st_ino, stat_before.st_mtime_ns)


async def test_a_renewal_changes_only_the_token(box) -> None:
    """The renewed listeners.yaml is the old one with another token: same policy version, same
    proxy guard, nothing else for Envoy to pick up (and, since W2-PF20 r2, no embedded list)."""
    clock, _redis, policy, listeners = box
    clock.offset = -2 * 86400
    await _first_start(listeners)
    old_text, old_token = listeners.read_text(encoding="utf-8"), _token_in(listeners)
    version = json.loads((policy / "current.json").read_text())["version"]
    clock.offset = 0
    loop = await sb.build_edge_policy_snapshot("global")
    assert loop.get("reason") == "content_unchanged" and loop.get("version") == version, loop
    new_token = _token_in(listeners)
    renewed = new_token != old_token
    assert renewed, "the token in listeners.yaml was not renewed"
    new_text = listeners.read_text(encoding="utf-8")
    only_token = new_text == old_text.replace(old_token, new_token)
    assert only_token, "the renewal changed more than the token in listeners.yaml"
    # W2-PF20 r2: and the renewal never brings an embedded list snapshot back.
    assert "policy_bundle" not in new_text
    assert "suffix_b64" not in new_text
    assert json.loads((policy / "current.json").read_text())["version"] == version


async def test_a_listeners_file_that_missed_a_renewal_gets_it_at_the_next_loop(box) -> None:
    """The renewal reached wasm_plugin_config.json but not listeners.yaml (the patch failed once:
    a write error, the file being replaced). The next loop finds the JSON's token still good and
    mints nothing; it must still bring that token into listeners.yaml."""
    clock, _redis, policy, listeners = box
    clock.offset = -2 * 86400
    await _first_start(listeners)
    stale_text = listeners.read_text(encoding="utf-8")
    clock.offset = -LOOP_SECONDS
    await sb.build_edge_policy_snapshot("global")
    listeners.write_text(stale_text, encoding="utf-8")  # as if that loop's patch had failed
    clock.offset = 0
    loop = await sb.build_edge_policy_snapshot("global")
    assert loop.get("reason") == "content_unchanged", loop
    same = _token_in(listeners) == _token_in(policy / "wasm_plugin_config.json")
    assert same, "listeners.yaml still holds a token the renewal had replaced"
    assert _claims(_token_in(listeners))["exp"] - time.time() >= ENVOY_DRAIN_SECONDS


async def test_a_token_that_cannot_be_minted_keeps_the_old_one(box, monkeypatch) -> None:
    """The signing key is unreadable for a moment: the files keep their token (an empty one would
    switch the filter's batches and policy refresh off); the next loop tries again."""
    clock, _redis, policy, listeners = box
    clock.offset = -2 * 86400
    await _first_start(listeners)
    old_token = _token_in(listeners)
    clock.offset = 0

    def _boom(**_kw):
        raise RuntimeError("JWT private key not found")

    monkeypatch.setattr(cst, "issue_classify_service_token", _boom)
    loop = await sb.build_edge_policy_snapshot("global")
    assert loop.get("reason") == "content_unchanged", loop
    kept = _token_in(listeners) == old_token == _token_in(policy / "wasm_plugin_config.json")
    assert kept, "a failed mint changed the token in listeners.yaml or wasm_plugin_config.json"


def test_an_expired_or_foreign_filter_token_is_still_refused(monkeypatch) -> None:
    """The route's rule is untouched: only a valid classify token of the filter's own subject."""
    _patch_lifespan_deps(monkeypatch)
    expired = jwt_tokens.issue_access_token(
        sub="envoy-wasm", tenant_id="global", roles=["service"], expires_seconds=-60,
        audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    other_subject = jwt_tokens.issue_access_token(
        sub="email-ingester", tenant_id="global", roles=["service"], expires_seconds=600,
        audience=config_mod.JWT_AUDIENCE_CLASSIFY,
    )
    console = jwt_tokens.issue_access_token(sub="envoy-wasm", tenant_id="global", roles=["superadmin"])
    assert (_post_batch(expired).status_code, _post_batch(expired).json()["detail"]) == (401, "Expired jwt_token")
    assert _post_batch(other_subject).status_code == 403
    assert _post_batch(console).status_code == 401


def test_the_in_step_check_of_listeners_yaml_fails_closed(tmp_path: Path, monkeypatch) -> None:
    """Whether listeners.yaml holds the JSON's token: only an unset listeners path is 'in step'
    without a look; a file that cannot be read or compared is 'not in step' (patch and log)."""
    from sidecar.app.edge_policy.wasm_envoy_patch import listeners_carry_classify_jwt_of

    cfg, lst = tmp_path / "wasm_plugin_config.json", tmp_path / "listeners.yaml"
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", "")
    assert listeners_carry_classify_jwt_of(cfg) is True
    monkeypatch.setattr(config_mod, "LISTENERS_YAML_PATH", str(lst))
    assert listeners_carry_classify_jwt_of(cfg) is False  # neither file
    cfg.write_text(json.dumps({"classify_jwt": "tok-a"}), encoding="utf-8")
    assert listeners_carry_classify_jwt_of(cfg) is False  # no listeners.yaml
    lst.write_text('value: |\n  {"policy_dir":"/p","classify_jwt":"tok-a"}\n', encoding="utf-8")
    assert listeners_carry_classify_jwt_of(cfg) is True
    lst.write_text('value: |\n  {"policy_dir":"/p","classify_jwt":"tok-b"}\n', encoding="utf-8")
    assert listeners_carry_classify_jwt_of(cfg) is False
    cfg.write_text("{not json", encoding="utf-8")
    assert listeners_carry_classify_jwt_of(cfg) is False
    cfg.write_text(json.dumps({"classify_jwt": ""}), encoding="utf-8")
    lst.write_text('value: |\n  {"policy_dir":"/p","classify_jwt":""}\n', encoding="utf-8")
    assert listeners_carry_classify_jwt_of(cfg) is False  # an empty token is never "in step"
