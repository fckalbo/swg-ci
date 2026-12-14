"""Free pack compose (--print-compose): services, memory budget, RBI caps."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

if not shutil.which("docker"):
    pytest.exit("docker required for pack layout tests", returncode=2)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import (  # noqa: E402
    build_compose_test_env,
    merged_pack_config,
    render_goblin_fixture_dir,
)
from gateway_reserve_gen import load_committed_gateway_reserve  # noqa: E402
from max_sessions import effective_max_sessions  # noqa: E402
from pack_memory_budget import compute_gateway_reserve_mib, sessions_table  # noqa: E402

LITE_FORBIDDEN = frozenset(
    {"triton", "milvus", "etcd", "email-ingester", "mail-engine", "mail-processing-sidecar"}
)
COMMUNITY_REQUIRED = frozenset(
    {"triton", "email-ingester", "mail-engine", "dlp-worker", "clamav", "goblin-control"}
)
COMMUNITY_FORBIDDEN = frozenset({"milvus", "etcd"})

GOBLIN_SERVICES = (
    "goblin-volume-init",
    "goblin-control",
    "goblin-runner",
    "goblin-proxy",
    "goblin-turn-render",
    "goblin-turn",
)


@pytest.fixture(scope="module")
def fixture_dir() -> Path:
    return render_goblin_fixture_dir()


@pytest.fixture(scope="module")
def compose_env(fixture_dir: Path) -> dict[str, str]:
    return build_compose_test_env(fixture_dir=fixture_dir)


def _merged(pack: str, compose_env: dict[str, str]) -> dict:
    return merged_pack_config(pack, compose_env)


def test_lite_pack_services(compose_env: dict[str, str]) -> None:
    merged = _merged("lite", compose_env)
    names = set(merged.get("services") or {})
    for svc in GOBLIN_SERVICES:
        assert svc in names, f"missing goblin svc {svc}"
    for bad in LITE_FORBIDDEN:
        assert bad not in names, f"lite must not include {bad}"


def test_community_pack_services(compose_env: dict[str, str]) -> None:
    merged = _merged("community", compose_env)
    names = set(merged.get("services") or {})
    for svc in COMMUNITY_REQUIRED:
        assert svc in names, f"community missing {svc}"
    for bad in COMMUNITY_FORBIDDEN:
        assert bad not in names


def test_pack_gateway_reserve_from_compose(compose_env: dict[str, str]) -> None:
    committed = load_committed_gateway_reserve()
    for pack in ("lite", "community"):
        for state, sso in (("sso_off", "0"), ("sso_on", "1")):
            merged = _merged(pack, dict(compose_env, SWG_SSO_ENABLED=sso))
            gw = compute_gateway_reserve_mib(merged)
            assert gw == committed[pack][state], (pack, state)
            print(f"pack={pack} {state} gateway_reserve_mib={gw} (non-Goblin limits + 1GiB OS)")


def test_lite_rbi_sessions_table(compose_env: dict[str, str]) -> None:
    # The published table is on the SSO-on number (docs/packs.md): never too little.
    gw = load_committed_gateway_reserve()["lite"]["sso_on"]
    table = sessions_table("lite", (8, 12, 16), gateway_reserve_mib=gw)
    print(f"Lite remote-browser sessions (gateway_reserve_mib={gw}):")
    for ram_gb, want in table:
        got = effective_max_sessions(
            configured=10,
            licence_cap=25,
            mem_total_mib=ram_gb * 1024,
            gateway_reserve_mib=gw,
            appliance=True,
        )
        print(f"  {ram_gb} GiB -> {got}")
        assert got == want


def test_community_rbi_sessions_table(compose_env: dict[str, str]) -> None:
    gw = load_committed_gateway_reserve()["community"]["sso_on"]
    table = sessions_table("community", (16, 24, 32), gateway_reserve_mib=gw)
    print(f"Community remote-browser sessions (gateway_reserve_mib={gw}):")
    for ram_gb, want in table:
        got = effective_max_sessions(
            configured=10,
            licence_cap=25,
            mem_total_mib=ram_gb * 1024,
            gateway_reserve_mib=gw,
            appliance=True,
        )
        print(f"  {ram_gb} GiB -> {got}")
        assert got == want

def test_community_sidecar_does_not_wait_for_a_healthy_ai(compose_env: dict[str, str]) -> None:
    """Plan WP3 / F6 guard: an AI that never gets ready must not keep the sidecar
    (and therefore Envoy, which waits for a healthy sidecar) from starting. The
    sidecar side of this is sidecar /health not failing on the AI
    (sidecar/tests/test_main_lifespan_edges.py::test_health_stays_ok_when_ai_is_down)."""
    merged = _merged("community", compose_env)
    deps = (merged["services"]["sidecar-a"].get("depends_on") or {})
    assert deps.get("triton", {}).get("condition") != "service_healthy"
    envoy_deps = merged["services"]["envoy-a"].get("depends_on") or {}
    for name, dep in envoy_deps.items():
        if dep.get("condition") == "service_healthy":
            sub = merged["services"][name].get("depends_on") or {}
            assert sub.get("triton", {}).get("condition") != "service_healthy", name


@pytest.mark.parametrize("pack", ["lite", "community"])
def test_every_service_has_memory_limit_and_restart_policy(pack: str, compose_env: dict[str, str]) -> None:
    """Plan WP6 / F5 class check: a service without a memory limit can eat the
    remote browser's memory; one without a restart policy stays down after a crash
    (rc12: email-ingester). One-shot init jobs say restart "no" explicitly."""
    services = _merged(pack, compose_env).get("services") or {}
    no_limit = [
        n
        for n, s in services.items()
        if not s.get("mem_limit") and not (((s.get("deploy") or {}).get("resources") or {}).get("limits") or {}).get("memory")
    ]
    no_restart = [n for n, s in services.items() if not s.get("restart")]
    assert not no_limit, f"{pack}: no memory limit: {sorted(no_limit)}"
    assert not no_restart, f"{pack}: no restart policy: {sorted(no_restart)}"


def test_compose_rendering_leaves_no_repo_dotenv(compose_env: dict[str, str]) -> None:
    """Plan D10: rendering a pack (as gateway_reserve_gen.py does) must not leave
    an empty .env in the checkout; the Go tests refuse a repo .env."""
    dotenv = ROOT / ".env"
    if dotenv.exists():
        pytest.skip("a .env already exists in this checkout")
    _merged("lite", compose_env)
    assert not dotenv.exists()


def test_community_clamav_survives_a_signature_reload(compose_env: dict[str, str]) -> None:
    """rc13: with internet, freshclam fetched the full signatures and clamd was
    OOM-killed at 768m during the reload (old and new databases in memory)."""
    clam = _merged("community", compose_env)["services"]["clamav"]
    env = clam.get("environment") or {}
    if isinstance(env, list):
        env = dict(e.split("=", 1) for e in env)
    assert env.get("CLAMD_CONF_ConcurrentDatabaseReload") == "no"
    assert int(clam["mem_limit"]) >= 1536 * 1024 * 1024


@pytest.mark.parametrize("pack", ["lite", "community"])
def test_rule_changes_reach_cached_sites_within_a_minute(pack: str, compose_env: dict[str, str]) -> None:
    """rc14: an admin override stayed hidden for 10 minutes behind the Wasm verdict cache."""
    env = _merged(pack, compose_env)["services"]["sidecar-a"].get("environment") or {}
    if isinstance(env, list):
        env = dict(e.split("=", 1) for e in env)
    assert int(env.get("WASM_VERDICT_CACHE_TTL_MS", "600000")) <= 60000


def test_email_ingester_runs_the_ingester(compose_env: dict[str, str]) -> None:
    """rc15: without a command it ran the sidecar image default (a second gunicorn
    sidecar), never ingested mail, and was OOM-killed."""
    svc = _merged("community", compose_env)["services"]["email-ingester"]
    assert svc.get("working_dir") == "/app/email_ingest"
    assert svc.get("command") == ["python", "main.py"]


@pytest.mark.parametrize("pack", ["lite", "community"])
def test_without_sso_keycloak_is_absent(pack: str, compose_env: dict[str, str]) -> None:
    """W2-L: default render (SWG_SSO_ENABLED unset/0) must not start Keycloak."""
    env = dict(compose_env)
    env["SWG_SSO_ENABLED"] = "0"
    names = set(_merged(pack, env).get("services") or {})
    for svc in ("keycloak", "keycloak-db", "keycloak-init"):
        assert svc not in names, f"{pack} without SSO must not include {svc}"


@pytest.mark.parametrize("pack", ["lite", "community"])
def test_with_sso_keycloak_has_room_above_its_heap(pack: str, compose_env: dict[str, str]) -> None:
    """W2-L / rc14: with SSO on, Keycloak ≥768 MiB (heap 384) and Postgres is counted."""
    env = dict(compose_env)
    env["SWG_SSO_ENABLED"] = "1"
    services = _merged(pack, env)["services"]
    kc = services["keycloak"]
    assert int(kc["mem_limit"]) >= 768 * 1024 * 1024
    db = services["keycloak-db"]
    # 512 MiB default: enough for one Keycloak realm DB without matching Keycloak's JVM budget.
    assert int(db["mem_limit"]) >= 512 * 1024 * 1024


@pytest.mark.parametrize("pack", ["lite", "community"])
def test_goblin_volume_init_can_reread_its_overlays(pack: str, compose_env: dict[str, str]) -> None:
    """rc15: the recursive chown of the 0700 overlay folder failed on the second stack
    start without DAC_READ_SEARCH, and the whole stack stayed down."""
    init = _merged(pack, compose_env)["services"]["goblin-volume-init"]
    if "chown -R" in str(init.get("command")):
        assert "DAC_READ_SEARCH" in (init.get("cap_add") or [])
    assert init.get("network_mode") == "none"


@pytest.mark.parametrize("pack", ["lite", "community"])
def test_goblin_control_trusts_the_ca_file_not_its_own_leaf(pack: str, compose_env: dict[str, str]) -> None:
    """D2: the :4443 certificate is issued by the appliance CA, so goblin-control must
    verify against the CA copy (an override placed before the vendored file was lost)."""
    gc = _merged(pack, compose_env)["services"]["goblin-control"]
    env = gc.get("environment") or {}
    if isinstance(env, list):
        env = dict(e.split("=", 1) for e in env)
    assert env.get("GOBLIN_TLS_CA") == "/run/secrets/tls-ca.crt"
    assert any(v.get("target") == "/run/secrets/tls-ca.crt" for v in gc.get("volumes") or [])


@pytest.mark.parametrize("pack", ["lite", "community"])
def test_with_sso_keycloak_init_retries_until_keycloak_answers(pack: str, compose_env: dict[str, str]) -> None:
    """rc16 / W2-L: with SSO on, keycloak-init must retry until Keycloak answers."""
    env = dict(compose_env)
    env["SWG_SSO_ENABLED"] = "1"
    cmd = " ".join(_merged(pack, env)["services"]["keycloak-init"].get("command") or [])
    assert "seq 1 60" in cmd and "keycloak_configure_ai_swg.py" in cmd


def _sidecar_env(pack: str, compose_env: dict[str, str]) -> dict[str, str]:
    env = _merged(pack, compose_env)["services"]["sidecar-a"].get("environment") or {}
    if isinstance(env, list):
        env = dict(e.split("=", 1) for e in env)
    return {k: str(v) for k, v in env.items()}


def _on(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes")


def test_community_modules_are_switched_on(compose_env: dict[str, str]) -> None:
    """rc17 (B8): the Community licence unlocked cases, mail links, Shadow IT and DLP,
    but their runtime flags were off, so none of them ever produced anything."""
    env = _sidecar_env("community", compose_env)
    for flag in ("FF_CORRELATOR_ENABLED", "FF_EMAIL_LINK_EMITTER", "FF_SHADOW_IT_POLISH"):
        assert _on(env.get(flag)), flag
    assert int(env.get("SHADOW_IT_INTERVAL_SECONDS", "3600")) <= 900
    # DLP: every eligible upload tapped, alert-only stream path, consumed by dlp-worker.
    assert _on(env.get("DLP_TAP_REDIS_STREAM"))
    assert _on(env.get("DLP_WORKER_EXTERNAL"))
    assert int(env.get("WASM_UPLOAD_TAP_ONE_IN_N", "10")) == 1
    assert not _on(env.get("WASM_UPLOAD_VERIFY_KILL", "true"))
    assert "dlp-worker" in _merged("community", compose_env)["services"]


def test_lite_has_none_of_the_community_modules(compose_env: dict[str, str]) -> None:
    env = _sidecar_env("lite", compose_env)
    for flag in ("FF_CORRELATOR_ENABLED", "FF_EMAIL_LINK_EMITTER", "FF_SHADOW_IT_POLISH", "DLP_TAP_REDIS_STREAM"):
        assert not _on(env.get(flag)), flag
    assert "dlp-worker" not in _merged("lite", compose_env)["services"]
