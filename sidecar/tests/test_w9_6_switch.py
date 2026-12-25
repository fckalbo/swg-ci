"""W9-6: the "Use my monitoring" switch (docs/design/w9-6-use-my-monitoring.md §10).

* Resolver (``scripts/appliance/resolve_modules.py``): the switch turns ``obs_full`` off and, where
  the layout runs it, prunes exactly that set; Prometheus and Alertmanager are never in it.
* Health (``metrics_api.dashboard_system_health``): Grafana and Loki say "off by your choice"
  (``not_configured`` + ``detail: off_by_choice``, a status W9-3's Nagios/Zabbix checks read as OK),
  are not probed, and ``/ready`` is unchanged.
* Routes (``GET|PUT /admin/monitoring/own``): superadmin, control router, every change through
  ``guarded_admin_change``; trail down or agent down -> 503 and nothing changes; the agent's refusal
  (the operator's module list names ``obs_full``, ruling Q3) -> 409 and nothing changes.

No container is started; the resolver runs as a subprocess on the repository's registry.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import yaml
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity
from sidecar.app.modules import registry_loader
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.test_w9_2_metrics_push import FakeCollection

REPO = Path(__file__).resolve().parents[2]
RESOLVE = REPO / "scripts/appliance/resolve_modules.py"
REGISTRY = REPO / "config/modules/registry.yaml"
PROFILES = REPO / "compose/modules/profiles.yml"
ROUTE = "/admin/monitoring/own"
AGENT_PATH = "/v1/monitoring/own"

# The set the brief names, plus loki-init (a one-shot job of the same module, measured in §2).
MONITORING_SET = sorted(
    ["grafana_ha", "loki", "loki-init", "promtail", "tempo", "otel-collector", "cadvisor"]
)
NEVER = {"prometheus_ha", "alertmanager"}
SIDECARS = {"sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"}
NOTHING_LINE = "Nothing to switch off on this edition"


# --- resolver ---------------------------------------------------------------------------------------


def _resolve(
    tmp_path: Path,
    layout: str,
    *,
    env_switch: str | None = None,
    stack_env: str | None = None,
    pack: str | None = None,
    modules: str = "",
    registry: Path | None = None,
    fmt: str = "json",
    operator_file: Path | None = None,
) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in {"SWG_OWN_MONITORING", "AMASTAN_MODULES_FILE", "SWG_PACK"}}
    if env_switch is not None:
        env["SWG_OWN_MONITORING"] = env_switch
    dotenv = tmp_path / "stack.env"
    dotenv.write_text(stack_env or "", encoding="utf-8")
    cmd = [
        sys.executable,
        str(RESOLVE),
        "--layout",
        layout,
        "--modules",
        modules,
        "--format",
        fmt,
        "--operator-file",
        str(operator_file or tmp_path / "no-operator-modules.yaml"),
        "--stack-env",
        str(dotenv),
    ]
    if pack:
        cmd += ["--pack", pack]
    if registry:
        cmd += ["--registry", str(registry)]
    return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=REPO, timeout=60)


def _json(proc: subprocess.CompletedProcess) -> dict:
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_ha_switch_drops_exactly_the_monitoring_set(tmp_path: Path) -> None:
    off = _json(_resolve(tmp_path, "ha"))
    on = _json(_resolve(tmp_path, "ha", env_switch="1"))

    assert off["enabled"]["obs_full"] is True and "mod-obs_full" in off["compose_profiles"]
    assert off["own_monitoring"] == {"on": False, "source": "default", "stops": MONITORING_SET}
    assert off["prune_services"] == []

    assert on["enabled"]["obs_full"] is False
    assert on["meta"]["obs_full"]["reason"] == "own_monitoring"
    assert set(off["compose_profiles"]) - set(on["compose_profiles"]) == {"mod-obs_full"}
    assert set(on["compose_profiles"]) - set(off["compose_profiles"]) == set()
    assert on["prune_services"] == MONITORING_SET
    assert on["own_monitoring"] == {"on": True, "source": "env", "stops": MONITORING_SET}
    assert not NEVER & set(on["prune_services"]) and not SIDECARS & set(on["prune_services"])
    for mod_id, state in off["enabled"].items():
        if mod_id != "obs_full":
            assert on["enabled"][mod_id] == state, mod_id

    shell = _resolve(tmp_path, "ha", env_switch="1", fmt="shell")
    assert shell.returncode == 0, shell.stderr
    assert "AMASTAN_MODULES_OWN_MONITORING=1" in shell.stdout.splitlines()
    assert "AMASTAN_MODULE_PROFILES+=(mod-obs_full)" not in shell.stdout
    off_shell = _resolve(tmp_path, "ha", fmt="shell")
    assert "AMASTAN_MODULES_OWN_MONITORING=0" in off_shell.stdout.splitlines()


@pytest.mark.parametrize(
    ("text", "env_switch", "want", "source"),
    [
        ("SWG_OWN_MONITORING=1\n", None, True, "stack_env"),
        ("SWG_OWN_MONITORING=1\nSWG_OWN_MONITORING=0\n", None, False, "stack_env"),
        ('  SWG_OWN_MONITORING = "1"  \n', None, True, "stack_env"),
        ("# SWG_OWN_MONITORING=1\n", None, False, "default"),
        ("SWG_OWN_MONITORING=true\n", None, False, "stack_env"),
        ("SWG_OWN_MONITORING=yes\n", None, False, "stack_env"),
        ("SWG_OWN_MONITORING=1\n", "0", False, "env"),
        ("SWG_OWN_MONITORING=0\n", "1", True, "env"),
        ("", " 1 ", True, "env"),
    ],
)
def test_switch_reader(tmp_path: Path, text: str, env_switch: str | None, want: bool, source: str) -> None:
    out = _json(_resolve(tmp_path, "ha", env_switch=env_switch, stack_env=text))
    assert out["own_monitoring"]["on"] is want
    assert out["own_monitoring"]["source"] == source
    assert out["enabled"]["obs_full"] is (not want)


@pytest.mark.parametrize("fmt", ["json", "shell"])
def test_switch_on_and_modules_naming_obs_full_is_refused(tmp_path: Path, fmt: str) -> None:
    """Ruling W9-6 Q3: never override the operator. Exit 3, both settings named, nothing on stdout."""
    proc = _resolve(tmp_path, "ha", env_switch="1", modules="core,dlp,obs_full", fmt=fmt)
    assert proc.returncode == 3, (proc.returncode, proc.stdout, proc.stderr)
    assert proc.stdout == ""
    assert "SWG_OWN_MONITORING=1" in proc.stderr and "--modules" in proc.stderr and "obs_full" in proc.stderr
    assert "Nothing was changed" in proc.stderr


def test_switch_on_and_the_operator_file_enabling_obs_full_is_refused(tmp_path: Path) -> None:
    """The operator's saved choice (/etc/amastan/modules.yaml) is not overridden either."""
    op = tmp_path / "modules.yaml"
    op.write_text("enabled: [core, dlp, obs_full]\n", encoding="utf-8")
    proc = _resolve(tmp_path, "ha", env_switch="1", operator_file=op)
    assert proc.returncode == 3, (proc.returncode, proc.stdout, proc.stderr)
    assert proc.stdout == ""
    assert "SWG_OWN_MONITORING=1" in proc.stderr and str(op) in proc.stderr and "obs_full" in proc.stderr


def test_modules_naming_obs_full_with_the_switch_off_runs_the_set(tmp_path: Path) -> None:
    out = _json(_resolve(tmp_path, "ha", env_switch="0", modules="core,dlp,obs_full"))
    assert out["enabled"]["obs_full"] is True and "mod-obs_full" in out["compose_profiles"]
    # ``stops`` is what the switch would stop on this layout; with it off nothing is pruned for it.
    assert out["own_monitoring"] == {"on": False, "source": "env", "stops": MONITORING_SET}


def test_switch_on_and_modules_without_obs_full_stops_nothing_more(tmp_path: Path) -> None:
    proc = _resolve(tmp_path, "ha", env_switch="1", modules="core,dlp")
    out = _json(proc)
    assert out["enabled"]["obs_full"] is False and out["own_monitoring"]["stops"] == []
    assert NOTHING_LINE in proc.stderr


@pytest.mark.parametrize(("layout", "pack"), [("lite", "community"), ("standard", None)])
def test_nothing_to_stop_where_the_layout_does_not_run_the_set(tmp_path: Path, layout: str, pack: str | None) -> None:
    off = _json(_resolve(tmp_path, layout, pack=pack))
    proc = _resolve(tmp_path, layout, pack=pack, env_switch="1")
    on = _json(proc)
    assert on["own_monitoring"] == {"on": True, "source": "env", "stops": []}
    assert on["compose_profiles"] == off["compose_profiles"]
    assert on["prune_services"] == []
    assert on["enabled"] == off["enabled"]
    assert NOTHING_LINE in proc.stderr
    assert "Prometheus and alerts stay on" in proc.stderr


def test_resolver_refuses_a_registry_that_would_stop_prometheus(tmp_path: Path) -> None:
    raw = yaml.safe_load(REGISTRY.read_text(encoding="utf-8"))
    raw["modules"]["obs_full"]["services"] = list(raw["modules"]["obs_full"]["services"]) + ["prometheus_ha"]
    bad = tmp_path / "registry.yaml"
    bad.write_text(yaml.safe_dump(raw), encoding="utf-8")
    for fmt in ("json", "shell"):
        proc = _resolve(tmp_path, "ha", env_switch="1", registry=bad, fmt=fmt)
        assert proc.returncode == 2, (proc.returncode, proc.stdout)
        assert proc.stdout == "", "nothing may be printed for eval"
        assert "never" in proc.stderr and "prometheus_ha" in proc.stderr
    raw["modules"]["obs_full"]["services"] = list(raw["modules"]["obs_full"]["services"])[:-1] + ["alertmanager"]
    bad.write_text(yaml.safe_dump(raw), encoding="utf-8")
    proc = _resolve(tmp_path, "ha", env_switch="1", registry=bad)
    assert proc.returncode == 2 and "alertmanager" in proc.stderr


def test_never_prometheus_or_alertmanager() -> None:
    from sidecar.app import own_monitoring

    reg = yaml.safe_load(REGISTRY.read_text(encoding="utf-8"))["modules"]
    for mod_id, spec in reg.items():
        assert not NEVER & set((spec or {}).get("services") or []), mod_id
        assert not NEVER & set((spec or {}).get("depends_on") or []), mod_id

    class _Loader(yaml.SafeLoader):
        pass

    _Loader.add_multi_constructor("!", lambda loader, _s, node: loader.construct_sequence(node)
                                  if isinstance(node, yaml.SequenceNode) else loader.construct_mapping(node))
    services = (yaml.load(PROFILES.read_text(encoding="utf-8"), Loader=_Loader) or {}).get("services") or {}
    for name in NEVER:
        assert name not in services or not any(
            str(p).startswith("mod-") for p in (services[name] or {}).get("profiles") or []
        ), name

    assert sorted(own_monitoring.STOPS) == sorted(reg["obs_full"]["services"]) == MONITORING_SET
    assert set(own_monitoring.NEVER) == NEVER
    assert not set(own_monitoring.STOPS) & set(own_monitoring.NEVER)
    assert own_monitoring.MODULE == "obs_full"


# --- Health rows ------------------------------------------------------------------------------------


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


class _Resp:
    status_code = 200
    text = "ready"


def _health_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    layout: str,
    pack: str | None,
    seed: str | None,
    doc: dict | None,
    stopped: frozenset[str] = frozenset(),
):
    """``stopped``: URL parts whose service is gone (the probe gets a connection error, as when the
    container was removed); every other probed service answers."""
    registry_loader.load_registry_raw.cache_clear()
    urls: list[str] = []

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            urls.append(str(url))
            if any(part in str(url) for part in stopped):
                raise metrics_mod.httpx.ConnectError("gone")
            return _Resp()

    monkeypatch.setenv("SWG_LAYOUT", layout)
    if pack:
        monkeypatch.setenv("SWG_PACK", pack)
    else:
        monkeypatch.delenv("SWG_PACK", raising=False)
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    if seed is None:
        monkeypatch.delenv("SWG_OWN_MONITORING", raising=False)
    else:
        monkeypatch.setenv("SWG_OWN_MONITORING", seed)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8000")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "https"))
    )
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=("healthy", 1.0, "uds"))
    )
    for flag in ("FF_FILE_SCAN_ENABLED", "FF_DNS_BLOCKING_ENABLED", "FF_OPA_ENABLED", "FF_ZTNA_ENABLED",
                 "FF_MAIL_PACK", "FF_URLVET_PACK", "DLP_ENGINE_CLASSIFY", "DLP_WORKER_EXTERNAL"):
        monkeypatch.setattr(config_mod, flag, False)
    store = FakeCollection()
    if doc is not None:
        store.docs.append({"_id": "switch", **doc})
    real = database_mod.authenticated_collection
    monkeypatch.setattr(
        database_mod, "authenticated_collection", lambda name: store if name == "own_monitoring" else real(name)
    )
    return urls


async def _rows(monkeypatch, **kw) -> tuple[dict[str, dict], list[str]]:
    urls = _health_env(monkeypatch, **kw)
    body = await metrics_mod.dashboard_system_health(_user())
    registry_loader.load_registry_raw.cache_clear()
    return {c["id"]: c for c in body["components"]}, urls


GONE = frozenset({"grafana_ha", "loki"})


def _assert_off_by_choice(row: dict) -> None:
    assert row["status"] == "not_configured", row
    assert row["detail"] == "off_by_choice", row
    assert row["reason"] == "own_monitoring", row
    assert "off by your choice" in row["honesty"].lower(), row
    assert "service status and alerts" in row["honesty"].lower(), row  # the page by its new name (RULING (CTO) W8 SWEEP EXTENSION)


@pytest.mark.asyncio
async def test_health_rows_off_by_choice_on_ha(monkeypatch: pytest.MonkeyPatch) -> None:
    by_id, urls = await _rows(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True}, stopped=GONE)
    _assert_off_by_choice(by_id["grafana"])
    assert by_id["grafana"]["group"] == "ops"
    _assert_off_by_choice(by_id["loki"])
    # P3-FOLD: "off by choice" only once the probe finds them gone (was: not probed at all).
    assert [u for u in urls if "grafana" in u] and [u for u in urls if "loki" in u], urls
    assert by_id["prometheus"]["status"] == "healthy"
    assert by_id["alertmanager"]["status"] == "healthy"
    # The console's "Alerts & monitoring" group (healthSummary.js SERVICE_GROUPS): no red row. Rows of
    # other groups follow this test's environment (no audit signing key here), not the switch.
    alerts_group = {"prometheus", "alertmanager", "loki", "grafana"}
    assert not [c for c in by_id.values() if c["id"] in alerts_group and c["status"] in ("unhealthy", "proxy_down")]


@pytest.mark.asyncio
async def test_health_rows_probed_when_the_switch_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    by_id, urls = await _rows(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": False})
    assert by_id["grafana"]["status"] == "healthy" and by_id["grafana"].get("detail") == "ops_tools"
    assert by_id["loki"]["status"] == "healthy"
    assert [u for u in urls if "grafana" in u] and [u for u in urls if "loki" in u]


@pytest.mark.asyncio
async def test_health_seed_used_only_without_a_switch_document(monkeypatch: pytest.MonkeyPatch) -> None:
    by_id, _ = await _rows(monkeypatch, layout="ha", pack=None, seed="1", doc=None, stopped=GONE)
    _assert_off_by_choice(by_id["grafana"])
    _assert_off_by_choice(by_id["loki"])
    # The audited document wins over what the last deploy rendered.
    by_id, _ = await _rows(monkeypatch, layout="ha", pack=None, seed="1", doc={"on": False})
    assert by_id["grafana"]["status"] == "healthy" and by_id["loki"]["status"] == "healthy"
    by_id, _ = await _rows(monkeypatch, layout="ha", pack=None, seed="0", doc={"on": True}, stopped=GONE)
    _assert_off_by_choice(by_id["grafana"])


def _assert_not_applied(row: dict) -> None:
    assert row["status"] == "unhealthy", row
    assert row["detail"] == "own_monitoring_not_applied", row
    assert row["reason"] == "own_monitoring", row
    assert "still runs" in row["honesty"].lower() and "not applied" in row["honesty"].lower(), row


@pytest.mark.asyncio
async def test_health_never_says_off_by_choice_while_a_stopped_service_still_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P3-FOLD: a deploy prune or a switch change that could not stop them leaves them answering.
    Health says so (red, "not applied"), never "off by your choice"."""
    by_id, _ = await _rows(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": True})
    _assert_not_applied(by_id["grafana"])
    assert by_id["grafana"]["group"] == "ops"
    _assert_not_applied(by_id["loki"])
    by_id, _ = await _rows(monkeypatch, layout="ha", pack=None, seed="1", doc=None, stopped=frozenset({"loki"}))
    _assert_off_by_choice(by_id["loki"])
    _assert_not_applied(by_id["grafana"])
    assert by_id["prometheus"]["status"] == "healthy" and by_id["alertmanager"]["status"] == "healthy"


@pytest.mark.asyncio
async def test_the_switch_probes_what_health_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import own_monitoring

    _rows_off, urls = await _rows(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": False})
    probes = own_monitoring.probe_urls()
    assert set(probes) == {"grafana_ha", "loki"}
    assert set(probes.values()) <= set(urls), (probes, urls)


@pytest.mark.asyncio
async def test_health_switch_read_failure_falls_back_to_the_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import own_monitoring

    _health_env(monkeypatch, layout="ha", pack=None, seed="1", doc=None)

    class Broken(FakeCollection):
        async def find_one(self, *_a, **_k):
            raise RuntimeError("mongo down")

    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: Broken())
    assert await own_monitoring.health_state() == {"on": True, "source": "seed"}
    monkeypatch.setenv("SWG_OWN_MONITORING", "0")
    assert await own_monitoring.health_state() == {"on": False, "source": "seed"}


@pytest.mark.asyncio
async def test_community_keeps_not_part_of_this_edition(monkeypatch: pytest.MonkeyPatch) -> None:
    """D9: where the edition does not run Grafana/Loki, the switch never pretends to stop them."""
    by_id, _ = await _rows(monkeypatch, layout="lite", pack="community", seed=None, doc={"on": True})
    assert by_id["grafana"]["status"] == "not_in_edition"
    assert "not part of this edition" in by_id["grafana"]["honesty"]
    assert by_id["loki"]["status"] == "not_in_edition"
    assert by_id["grafana"].get("detail") != "off_by_choice"


@pytest.mark.asyncio
async def test_ready_is_unchanged_by_the_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    async def outcome() -> object:
        try:
            return await app_main.ready()
        except HTTPException as exc:
            return ("http", exc.status_code, exc.detail)

    _health_env(monkeypatch, layout="ha", pack=None, seed=None, doc={"on": False})
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    off = await outcome()
    _health_env(monkeypatch, layout="ha", pack=None, seed="1", doc={"on": True})
    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    on = await outcome()
    assert on == off


# --- routes -----------------------------------------------------------------------------------------


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from sidecar.app import own_monitoring

    registry_loader.load_registry_raw.cache_clear()
    monkeypatch.setenv("SWG_LAYOUT", "ha")
    monkeypatch.delenv("SWG_PACK", raising=False)
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    monkeypatch.delenv("SWG_OWN_MONITORING", raising=False)
    e = session_env(monkeypatch, tmp_path, [account("root", ["superadmin"]), account("aud", ["auditor"])])
    store = FakeCollection()
    monkeypatch.setattr(
        database_mod, "authenticated_collection", lambda name: store if name == "own_monitoring" else None
    )
    calls: list[tuple] = []

    async def agent(method, path, json=None, *, timeout=None):
        calls.append((method, path, copy.deepcopy(json), timeout))
        on = bool((json or {}).get("own_monitoring"))
        return {"state": "on" if on else "off", "stopped": MONITORING_SET if on else [], "started": []}

    monkeypatch.setattr(own_monitoring, "host_agent_request", agent)
    monkeypatch.setattr(own_monitoring, "still_running", AsyncMock(return_value=[]))  # nothing answers
    # Round 3 (CTO RULING W9-6 Q-APPLIED): the route's probe; nothing answers, all confirmed gone.
    monkeypatch.setattr(
        own_monitoring, "probe_now", AsyncMock(return_value={"still_running": [], "not_answering": []}), raising=False
    )
    rows: list[dict] = []
    real = admin_audit_chain.record_admin_change

    async def record(*a, **k):
        rows.append(copy.deepcopy(k))
        return await real(*a, **k)

    monkeypatch.setattr(admin_audit_chain, "record_admin_change", record)
    yield e, store, calls, rows
    registry_loader.load_registry_raw.cache_clear()


def _switch_doc(store: FakeCollection) -> dict | None:
    hits = [d for d in store.docs if d.get("_id") == "switch"]
    return hits[0] if hits else None


def test_routes_are_a_control_router() -> None:
    from sidecar.app import own_monitoring

    assert ("control", own_monitoring.router) in app_main.ROUTER_GROUPS


def test_superadmin_only(env) -> None:
    _, store, calls, _ = env
    with TestClient(app_main.app) as client:
        sid = login(client, "aud")[1]
        assert client.get(ROUTE, headers=cookie_header(sid)).status_code == 403
        assert client.put(ROUTE, json={"on": True}, headers=cookie_header(sid)).status_code == 403
    assert store.docs == [] and calls == []


def test_get_on_ha_lists_what_it_stops_and_what_stays_on(env) -> None:
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.get(ROUTE, headers=cookie_header(sid))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["on"] is False and body["source"] == "default"
    assert body["stops"] == MONITORING_SET
    assert body["edition_runs_set"] is True and body["nothing_to_stop"] is False
    assert body["keeps"] == ["prometheus", "alertmanager", "health"]
    assert "Prometheus and alerts stay on" in body["note"]


def test_get_on_community_says_nothing_to_stop(env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", "community")
    registry_loader.load_registry_raw.cache_clear()
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.get(ROUTE, headers=cookie_header(sid))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["stops"] == [] and body["edition_runs_set"] is False and body["nothing_to_stop"] is True
    assert NOTHING_LINE in body["note"] and "Prometheus and alerts stay on" in body["note"]


def test_put_applies_through_the_agent_then_saves_and_audits(env) -> None:
    _, store, calls, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(ROUTE, json={"on": True}, headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["on"] is True and body["stopped"] == MONITORING_SET
        assert body["updated_by"] == "root" and body["updated_at"]
        got = client.get(ROUTE, headers=cookie_header(sid)).json()
        assert got["on"] is True and got["source"] == "switch" and got["updated_by"] == "root"
    assert calls == [("PUT", AGENT_PATH, {"own_monitoring": True}, calls[0][3])]
    assert calls[0][3] is not None and calls[0][3] >= 60
    doc = _switch_doc(store)
    assert doc and doc["on"] is True and doc["updated_by"] == "root" and doc.get("updated_at")
    mine = [k for k in rows if k.get("action") == "monitoring.own_switch"]
    states = [k["details"]["state"] for k in mine]
    assert states == ["started", "completed"], mine
    assert mine[0]["details"]["on"] is True and mine[0]["details"]["stops"] == MONITORING_SET


def test_trail_down_means_no_effect(env, monkeypatch: pytest.MonkeyPatch) -> None:
    _, store, calls, _ = env
    monkeypatch.setattr(admin_audit_chain, "record_admin_change", AsyncMock(side_effect=RuntimeError("trail down")))
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(ROUTE, json={"on": True}, headers=cookie_header(sid))
    assert r.status_code == 503, (r.status_code, r.text)
    assert calls == [], "the agent was called with the audit trail down"
    assert _switch_doc(store) is None


@pytest.mark.parametrize("failure", ["connect", "404", "500"])
def test_agent_down_means_nothing_saved(env, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    from sidecar.app import own_monitoring

    _, store, _calls, rows = env

    async def down(method, path, json=None, *, timeout=None):
        req = httpx.Request(method, f"http://agent{path}")
        if failure == "connect":
            raise httpx.ConnectError("agent socket missing", request=req)
        code = int(failure)
        raise httpx.HTTPStatusError("agent", request=req, response=httpx.Response(code, request=req))

    monkeypatch.setattr(own_monitoring, "host_agent_request", down)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(ROUTE, json={"on": True}, headers=cookie_header(sid))
    assert r.status_code == 503, (r.status_code, r.text)
    assert "nothing changed" in r.json()["detail"]
    assert _switch_doc(store) is None
    states = [k["details"]["state"] for k in rows if k.get("action") == "monitoring.own_switch"]
    assert states and states[0] == "started" and "completed" not in states


def test_agent_conflict_is_a_409_naming_both_settings(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling W9-6 Q3: the agent refuses (409) when the operator's module list names obs_full. The
    console says so with the sidecar's own fixed words (never the agent's text) and saves nothing."""
    from sidecar.app import own_monitoring

    _, store, _calls, rows = env

    async def conflict(method, path, json=None, *, timeout=None):
        req = httpx.Request(method, f"http://agent{path}")
        resp = httpx.Response(409, request=req, json={"detail": "<agent text is never echoed>"})
        raise httpx.HTTPStatusError("agent", request=req, response=resp)

    monkeypatch.setattr(own_monitoring, "host_agent_request", conflict)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(ROUTE, json={"on": True}, headers=cookie_header(sid))
    assert r.status_code == 409, (r.status_code, r.text)
    detail = r.json()["detail"]
    assert detail == own_monitoring.CONFLICT
    assert "SWG_OWN_MONITORING" in detail and "--modules" in detail and "obs_full" in detail
    assert "never echoed" not in r.text
    assert _switch_doc(store) is None
    states = [k["details"]["state"] for k in rows if k.get("action") == "monitoring.own_switch"]
    assert states == ["started", "failed"], states


def test_mongo_failure_after_the_agent_restores_the_previous_state(env, monkeypatch: pytest.MonkeyPatch) -> None:
    _, store, calls, _ = env

    async def broken(*_a, **_k):
        raise RuntimeError("mongo write failed")

    monkeypatch.setattr(store, "update_one", broken)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(ROUTE, json={"on": True}, headers=cookie_header(sid))
    assert r.status_code == 503, (r.status_code, r.text)
    assert [c[2] for c in calls] == [{"own_monitoring": True}, {"own_monitoring": False}]
    assert _switch_doc(store) is None


def test_put_refuses_unknown_fields(env) -> None:
    _, store, calls, _ = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        for body in ({"on": True, "services": ["prometheus_ha"]}, {"on": "yes"}, {}):
            r = client.put(ROUTE, json=body, headers=cookie_header(sid))
            assert r.status_code == 422, (body, r.status_code, r.text)
    assert calls == [] and store.docs == []


# --- P3-FOLD: the switch says "not applied" while a service it should have stopped still runs -------


def test_get_reports_not_applied_while_a_stopped_service_still_runs(env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import own_monitoring

    _, _store, _calls, _ = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        off = client.get(ROUTE, headers=cookie_header(sid)).json()
        assert off["applied"] is None and off["still_running"] == [] and off["not_answering"] == []
        put = client.put(ROUTE, json={"on": True}, headers=cookie_header(sid))
        assert put.status_code == 200 and put.json()["applied"] is True, put.text
        assert put.json()["not_answering"] == [], put.text
        probe = AsyncMock(return_value={"still_running": ["loki"], "not_answering": []})  # round 3 seam
        monkeypatch.setattr(own_monitoring, "probe_now", probe, raising=False)
        got = client.get(ROUTE, headers=cookie_header(sid)).json()
    assert got["on"] is True and got["applied"] is False and got["still_running"] == ["loki"], got
    assert got["not_answering"] == [], got
    assert probe.await_count == 1


@pytest.mark.asyncio
async def test_still_running_names_what_still_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import own_monitoring

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            if "loki" in str(url):
                raise own_monitoring.httpx.ConnectError("gone")
            return _Resp()

    monkeypatch.setattr(own_monitoring.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    assert await own_monitoring.still_running() == ["grafana_ha"]
