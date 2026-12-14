"""W3-P: capacity/memory contracts (F-025 HAProxy, F-031 Redis, F-079 limits, F-162 sessions).

Tests first: each assertion fails on programme tip before the fix lands.
No Docker required for the static checks; compose-render checks need Docker and
fail closed when it is absent under AMASTAN_REQUIRE_LIVE=1.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

MEM_TABLE = json.loads((ROOT / "config/packs/memory-limits.json").read_text(encoding="utf-8"))
CONN_TABLE = json.loads((ROOT / "config/packs/connection-ceilings.json").read_text(encoding="utf-8"))
LIVE = os.environ.get("AMASTAN_REQUIRE_LIVE", "").strip() == "1"


def _require_docker() -> None:
    if shutil.which("docker"):
        return
    if LIVE:
        pytest.fail("AMASTAN_REQUIRE_LIVE=1 but docker is not on PATH")
    pytest.skip("docker required for compose render check")


def _mem_limit_default(text: str, service: str) -> str | None:
    """Return the default inside ${SWG_*_MEM_LIMIT:-Xm} or a bare mem_limit for service."""
    # Find the service block (rough YAML-aware scan).
    m = re.search(
        rf"(?m)^  {re.escape(service)}:\n((?:    .*\n)+)",
        text,
    )
    if not m:
        return None
    block = m.group(1)
    for line in block.splitlines():
        if "mem_limit:" not in line:
            continue
        dm = re.search(r"\$\{[^:]+:-([^}]+)\}", line)
        if dm:
            return dm.group(1).strip()
        bare = line.split("mem_limit:", 1)[1].strip()
        if bare and not bare.startswith("$"):
            return bare
    return None


def test_memory_limits_table_matches_lite_compose_defaults() -> None:
    """F-079: lite.yml defaults equal the capacity table (peak + 30 %)."""
    text = (ROOT / "compose/layout/lite.yml").read_text(encoding="utf-8")
    for service, row in MEM_TABLE["lite"].items():
        if service.startswith("_"):
            continue
        got = _mem_limit_default(text, service)
        assert got is not None, f"lite.yml missing mem_limit for {service}"
        assert got == row["limit"], f"{service}: compose default {got!r} != table {row['limit']!r}"


def test_memory_limits_table_raises_sidecar_and_keycloak_above_audit_idle() -> None:
    """Audit idle was 83% / 78% of the old limits — new limits must be above peak×1.3 floor."""
    factor = float(MEM_TABLE["headroom_factor"])
    for service in ("sidecar-a", "keycloak"):
        row = MEM_TABLE["lite"][service]
        peak = row["peak_mib"]
        assert peak is not None
        floor = int(peak * factor)
        limit_mib = int(re.sub(r"[^0-9]", "", row["limit"]))
        if row["limit"].endswith("g"):
            limit_mib *= 1024
        assert limit_mib >= floor, f"{service}: limit {limit_mib} < peak×1.3 floor {floor}"


def test_connection_ceilings_match_haproxy_maxconn() -> None:
    """F-025: HAProxy maxconn follows named seats × connections_per_user."""
    cpu = int(CONN_TABLE["connections_per_user"])
    assert cpu == 40
    for pack, row in CONN_TABLE["packs"].items():
        want = int(row["named_seats"]) * cpu
        assert int(row["haproxy_maxconn"]) == want, pack
        cfg = row.get("haproxy_config")
        if not cfg:
            continue
        text = (ROOT / cfg).read_text(encoding="utf-8")
        m = re.search(r"(?m)^\s*maxconn\s+(\d+)\s*$", text)
        assert m, f"{cfg}: no maxconn line"
        assert int(m.group(1)) == int(row["haproxy_maxconn"]), (
            f"{cfg}: maxconn {m.group(1)} != table {row['haproxy_maxconn']} for {pack}"
        )


_REDIS_DATA_SERVICE_RE = re.compile(r"^redis(?:-master|-replica)?$")


def _is_redis_data_service(name: str) -> bool:
    """True for product Redis data nodes (not sentinels)."""
    return bool(_REDIS_DATA_SERVICE_RE.match(name))


class _ComposeLoader(yaml.SafeLoader):
    """Load compose YAML while ignoring compose-only tags (!override, !reset, !reset …)."""


def _compose_ignore_unknown(loader: yaml.Loader, tag_suffix: str, node: yaml.Node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _compose_ignore_unknown)


def _load_compose_doc(path: Path) -> dict:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}


def _merge_compose_services(files: list[Path]) -> dict:
    """Compose-spec-ish merge for services only (later file wins for scalars/maps; volumes append)."""
    merged: dict = {}
    for path in files:
        doc = _load_compose_doc(path)
        services = doc.get("services") or {}
        for name, spec in services.items():
            if not isinstance(spec, dict):
                continue
            if name not in merged:
                merged[name] = dict(spec)
                continue
            cur = merged[name]
            for key, val in spec.items():
                if key == "volumes" and isinstance(val, list):
                    prev = list(cur.get("volumes") or [])
                    cur["volumes"] = prev + list(val)
                elif key == "environment":
                    env: dict = {}
                    prev = cur.get("environment")
                    if isinstance(prev, dict):
                        env.update(prev)
                    elif isinstance(prev, list):
                        for item in prev:
                            if isinstance(item, str) and "=" in item:
                                k, v = item.split("=", 1)
                                env[k] = v
                    if isinstance(val, dict):
                        env.update(val)
                    elif isinstance(val, list):
                        for item in val:
                            if isinstance(item, str) and "=" in item:
                                k, v = item.split("=", 1)
                                env[k] = v
                    cur["environment"] = env
                else:
                    cur[key] = val
            merged[name] = cur
    return merged


def _command_uses_maxmemory_wrapper(spec: dict) -> bool:
    cmd = spec.get("command")
    text = " ".join(cmd) if isinstance(cmd, list) else (cmd or "")
    vols = " ".join(str(v) for v in (spec.get("volumes") or []))
    return "redis-with-maxmemory.sh" in text or (
        "redis-with-maxmemory.sh" in vols and "redis-with-maxmemory.sh" in text
    )


def _community_compose_files() -> list[Path]:
    return [
        ROOT / "docker-compose.yml",
        ROOT / "docker-compose.no-gpu.local.yml",
        ROOT / "docker-compose.stabilization.yml",
        ROOT / "compose/archive/docker-compose.ha-data.yml",
        ROOT / "compose/community/appliance-services.yml",
        ROOT / "compose/community/appliance-ha-deps.yml",
        ROOT / "compose/community/appliance-mail.yml",
        ROOT / "compose/community/appliance-scan.yml",
        ROOT / "compose/layout/standard.yml",
        ROOT / "compose/layout/lite.yml",
        ROOT / "compose/packs/community-pack.yml",
        ROOT / "compose/community/appliance-product-profiles.yml",
    ]


def _lab_ha_compose_files() -> list[Path]:
    return [
        ROOT / "docker-compose.yml",
        ROOT / "docker-compose.no-gpu.local.yml",
        ROOT / "docker-compose.stabilization.yml",
        ROOT / "compose/archive/docker-compose.email.yml",
        ROOT / "compose/archive/docker-compose.ha-data.yml",
        ROOT / "docker-compose.lab-appliance.yml",
    ]


def test_redis_maxmemory_and_volatile_lru_in_product_compose() -> None:
    """F-031: every product Redis starts with maxmemory + volatile-lru (not only mem_limit)."""
    policy = MEM_TABLE["redis_maxmemory"]["policy"]
    assert policy == "volatile-lru"
    # Wrapper owned by W3-P under stack-prepare; compose must mount and invoke it.
    wrapper = ROOT / "scripts/appliance/stack-prepare/redis-with-maxmemory.sh"
    assert wrapper.is_file(), "missing redis-with-maxmemory.sh wrapper"
    body = wrapper.read_text(encoding="utf-8")
    assert "maxmemory" in body
    assert "volatile-lru" in body or "REDIS_MAXMEMORY_POLICY" in body

    for path in (
        ROOT / "docker-compose.yml",
        ROOT / "docker-compose.appliance-data.yml",
    ):
        text = path.read_text(encoding="utf-8")
        assert "redis-with-maxmemory.sh" in text, f"{path.name}: redis must use maxmemory wrapper"
        assert "REDIS_MAXMEMORY" in text, f"{path.name}: REDIS_MAXMEMORY must be set"


def test_ha_owned_overlays_apply_maxmemory_wrapper_to_redis_master_and_replica() -> None:
    """F-031 r2: owned overlays (not archive ha-data) mount+invoke the wrapper for HA Redis."""
    for path in (
        ROOT / "docker-compose.lab-appliance.yml",
        ROOT / "compose/community/appliance-ha-deps.yml",
    ):
        text = path.read_text(encoding="utf-8")
        for svc in ("redis-master", "redis-replica"):
            assert re.search(rf"(?m)^  {svc}:\s*$", text), f"{path.name}: missing {svc} override"
        assert "redis-with-maxmemory.sh" in text, (
            f"{path.name}: HA redis-master/replica must use redis-with-maxmemory.sh "
            "(env-only REDIS_MAXMEMORY is ignored by redis-server)"
        )
        assert "command:" in text and "/redis-with-maxmemory.sh" in text


def test_every_redis_data_service_in_community_and_lab_uses_maxmemory_wrapper() -> None:
    """F-031 r2: merged Community + lab HA compose — every redis/redis-master/replica runs the wrapper.

    Pure YAML merge of the product file chain (compose config style; no Docker daemon).
    Sentinels are excluded (no maxmemory).
    """
    for label, files in (
        ("community", _community_compose_files()),
        ("lab-ha", _lab_ha_compose_files()),
    ):
        for path in files:
            assert path.is_file(), f"{label}: missing {path}"
        merged = _merge_compose_services(files)
        redis_services = sorted(n for n in merged if _is_redis_data_service(n))
        assert redis_services, f"{label}: expected redis data services in merge"
        for name in redis_services:
            spec = merged[name]
            assert _command_uses_maxmemory_wrapper(spec), (
                f"{label}: {name} command/volumes must invoke redis-with-maxmemory.sh; "
                f"got command={spec.get('command')!r}"
            )
            env = spec.get("environment") or {}
            env_text = env if isinstance(env, str) else json.dumps(env)
            assert "REDIS_MAXMEMORY" in env_text, f"{label}: {name} must set REDIS_MAXMEMORY"


def test_community_and_lab_compose_config_redis_wrapper_when_docker_available() -> None:
    """F-031 r2: real `docker compose config` for Community + lab HA when Docker CLI exists."""
    if not shutil.which("docker"):
        if LIVE:
            pytest.fail("AMASTAN_REQUIRE_LIVE=1 but docker is not on PATH")
        pytest.skip("docker required for live compose config render")

    sys.path.insert(0, str(ROOT / "scripts/goblin"))
    from compose_config_test import (  # noqa: WPS433
        appliance_pack_argv,
        build_compose_test_env,
        compose_argv_with_env_file,
        render_goblin_fixture_dir,
        run_compose_config,
    )

    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    env.pop("ADMIN_UI_SCHEME", None)

    lab_text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", lab_text, re.M)
    assert m, "HA_COMPOSE line not found"
    import shlex

    cases = [
        ("community", compose_argv_with_env_file(appliance_pack_argv("community", env))),
        ("lab-ha", shlex.split(m.group(1))),
    ]
    for label, argv in cases:
        cfg = run_compose_config(argv, env)
        services = cfg.get("services") or {}
        redis_services = sorted(n for n in services if _is_redis_data_service(n))
        assert redis_services, f"{label}: no redis data services in compose config"
        for name in redis_services:
            spec = services[name]
            assert _command_uses_maxmemory_wrapper(spec), (
                f"{label} compose config: {name} must run redis-with-maxmemory.sh"
            )


def test_redis_alert_fragment_exists_at_80_percent() -> None:
    """F-031: Prometheus alert at 80% of Redis maxmemory (fragment + promtool case)."""
    rules = ROOT / "monitoring/prometheus/alert-rules-w3p-redis.yml"
    assert rules.is_file(), "missing alert-rules-w3p-redis.yml"
    text = rules.read_text(encoding="utf-8")
    assert "RedisMemoryHigh" in text
    assert "0.8" in text
    # r3: multiproc-safe gate — stale redis_memory_* must not fire without scrape_ok.
    assert "redis_memory_scrape_ok" in text, "RedisMemoryHigh must gate on redis_memory_scrape_ok"
    case = ROOT / "tests/prometheus/alert-rules-w3p-redis.test.yml"
    assert case.is_file(), "missing promtool unit test for RedisMemoryHigh"
    case_text = case.read_text(encoding="utf-8")
    assert "redis_memory_scrape_ok" in case_text
    assert 'values: "0 0 0 0 0 0"' in case_text, "promtool must prove scrape_ok=0 keeps alert silent"


def test_box_key_uses_dedicated_0700_volume_not_backup_data() -> None:
    """W-3.1: BOX_PRIVATE_KEY_PATH on a dedicated box_key volume (not backup_data)."""
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.search(r"(?m)^  box_key_data:\s*$", compose), "named volume box_key_data missing"
    assert "BOX_PRIVATE_KEY_PATH" in compose
    assert "/var/lib/swg-box-key" in compose
    # Signing sidecars mount the key volume; backup_data stays for backups only.
    for svc in ("sidecar-a", "sidecar-b"):
        m = re.search(rf"(?m)^  {svc}:\n([\s\S]*?)(?=\n  [a-zA-Z0-9].*:|\Z)", compose)
        assert m, svc
        block = m.group(1)
        assert "box_key_data:/var/lib/swg-box-key" in block, f"{svc} must mount box_key_data"
        assert "BOX_PRIVATE_KEY_PATH=/var/lib/swg-box-key/box-private.pem" in block


def test_f340_mail_engine_has_no_notifications_inbox_grant() -> None:
    """F-340: mail-engine Mongo role must not write notifications_inbox."""
    init = (ROOT / "scripts/runtime/mongo-rs-init-compose.sh").read_text(encoding="utf-8")
    # Extract the mail-engine collections object from the JSON embedded in the script.
    m = re.search(
        r'"service":\s*"mail-engine"[\s\S]*?"collections":\s*\{([\s\S]*?)\}',
        init,
    )
    assert m, "mail-engine account missing from mongo-rs-init"
    coll_block = m.group(1)
    assert "notifications_inbox" not in coll_block, (
        "F-340: mail-engine must not hold notifications_inbox (forge/resolve risk)"
    )
    assert "mail_engine_status" in coll_block, "dedicated mail_engine_status collection required"

    sync = (ROOT / "sidecar/app/mail_engine/sync_graph.py").read_text(encoding="utf-8")
    assert "notifications_inbox" not in sync or "mail_engine_status" in sync
    assert "inbox.upsert_firing" not in sync
    assert "inbox.resolve" not in sync
    assert "mail_engine_status" in sync


def test_packs_cleanup_helper_removes_tmp_default_networks() -> None:
    """Packs/image cleanup: helper removes leftover tmp*_default Docker networks."""
    helper = ROOT / "scripts/ci/cleanup-tmp-compose-networks.sh"
    assert helper.is_file(), "missing cleanup-tmp-compose-networks.sh"
    text = helper.read_text(encoding="utf-8")
    assert "tmp" in text and "_default" in text
    packs = (ROOT / "scripts/ci/test-packs.sh").read_text(encoding="utf-8")
    assert "cleanup-tmp-compose-networks" in packs, "test-packs.sh must trap the cleanup helper"


def test_f162_stack_start_rewrites_goblin_max_sessions() -> None:
    """F-162: prep_goblin_gateway_reserve also recomputes GOBLIN_MAX_SESSIONS from RAM+reserve."""
    text = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    assert "GOBLIN_MAX_SESSIONS" in text
    # Must no longer claim sessions stay at the Setup value only.
    assert "GOBLIN_MAX_SESSIONS stays the Setup one" not in text
    assert "prep_goblin_max_sessions" in text or "GOBLIN_MAX_SESSIONS=$" in text or (
        "render_appliance_max_sessions" in text
    )


@pytest.mark.parametrize(
    "cfg",
    [
        "config/haproxy/haproxy-standard.cfg",
        "config/haproxy.cfg",
    ],
)
def test_haproxy_maxconn_not_the_old_4096_blanket(cfg: str) -> None:
    text = (ROOT / cfg).read_text(encoding="utf-8")
    m = re.search(r"(?m)^\s*maxconn\s+(\d+)\s*$", text)
    assert m, cfg
    # Old blanket was 4096 on both files; standard must drop to the Lite/Community ceiling.
    if cfg.endswith("haproxy-standard.cfg"):
        assert int(m.group(1)) == 1000
    else:
        assert int(m.group(1)) == 4000
