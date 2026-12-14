#!/usr/bin/env bash
# The ai-guard overlay is included only when the ai_guard module is enabled, and when it is
# the guard sits on its own internal network with exactly two peers (redis-master, sidecar-a).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
command -v docker >/dev/null 2>&1 || { echo "ERROR: docker required" >&2; exit 2; }

# shellcheck disable=SC1091
source "${ROOT}/scripts/release/lib-community-compose.sh"

# Fixture env (same recipe as test-compose-modules-matrix.sh; Goblin needs its own values).
GOB_TMP="$(mktemp -d "${TMPDIR:-/var/tmp}/ai-guard-compose.XXXXXX")"
# Some services reference ./.env via env_file; like test-compose-modules-matrix.sh, provide an
# empty one for the render only and remove it again (never left in the repo).
DOTENV_CREATED=0
if [[ ! -f "${ROOT}/.env" ]]; then
  : >"${ROOT}/.env"
  DOTENV_CREATED=1
fi
cleanup() {
  rm -rf "${GOB_TMP}"
  [[ "${DOTENV_CREATED}" == "1" ]] && rm -f "${ROOT}/.env"
  return 0
}
trap cleanup EXIT
FIXTURE="${ROOT}/config/fixtures/compose-locks.env"
set -a
# shellcheck disable=SC1090
source "${FIXTURE}"
set +a
bash scripts/goblin/render-appliance-env.sh --fixture --out "${GOB_TMP}" >/dev/null
set -a
# shellcheck disable=SC1090
source "${FIXTURE}"
# shellcheck disable=SC1090
source "${GOB_TMP}/appliance.env"
set +a
export MONGODB_URI="mongodb://fixture:fixture@mongo-rs-0:27017/?authSource=admin"
export GOBLIN_ENV_FILE="${GOB_TMP}/appliance.env"

# Obvious fixture dummies; never a committed .env.
export AI_GUARD_INTERNAL_TOKEN="fixture-dummy-ai-guard-token-not-a-secret"
export AI_GUARD_REDIS_PASSWORD="fixture-dummy-ai-guard-redis-not-a-secret"

# argv MODULES [PACK] -> the compose command line (pack defaults to community).
argv_for() {
  local modules="${1:-}" pack="${2:-community}"
  AMASTAN_COMMUNITY_PACK="${pack}" AMASTAN_COMMUNITY_MODULES="${modules}" amastan_community_compose_argv 2>/dev/null
}

render() {
  local argv
  argv="$(argv_for "$@")"
  # shellcheck disable=SC2086
  ${argv} --env-file "${FIXTURE}" config --format json
}

OFF="$(render "")"
ON="$(render "core,ai_guard")"
# R47b: amastan-stack-up exports the hash of the rendered envoy-standard.yaml; a new hash changes
# envoy-a's definition, so `compose up -d` recreates it (the single-file bind mount would keep the
# old inode). Unset (other callers, CI) it renders as "none".
SHA_SET="$(AMASTAN_ENVOY_CONFIG_SHA=0123abcd render "core,ai_guard")"

# Lite pack: the guard is a Community-pack module. Naming ai_guard on Lite must not add the
# overlay or its profile (the Lite image does not ship amastan/ai-guard, so `up --pull never`
# would fail the whole stack).
LITE_ARGV="$(argv_for "core,ai_guard" lite)"
case " ${LITE_ARGV} " in
  *appliance-ai-guard.yml*) echo "FAIL: Lite argv includes the ai-guard overlay" >&2; exit 1 ;;
esac
case " ${LITE_ARGV} " in
  *" --profile mod-ai-guard "*) echo "FAIL: Lite argv includes --profile mod-ai-guard" >&2; exit 1 ;;
esac
# The overlay follows the RESOLVED module set, not SWG_MODULES_ENABLED: a registry copy with
# community ai_guard: on and NO module override yields the overlay (and the resolved list holds
# ai_guard); Lite on the same registry still does not.
REG_COPY="${GOB_TMP}/registry-guard-on.yaml"
python3 -I - "${ROOT}/config/modules/registry.yaml" "${REG_COPY}" <<'PYREG'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
head, sep, tail = text.partition("\n  community:\n")
assert sep, "community pack_defaults block not found"
block, rest = tail.split("\n\nmodules:", 1)
block = re.sub(r"(?m)^    ai_guard: off$", "    ai_guard: on", block)
assert "ai_guard: on" in block
open(sys.argv[2], "w", encoding="utf-8").write(head + sep + block + "\n\nmodules:" + rest)
PYREG
RESOLVED_ARGV="$(AMASTAN_MODULES_REGISTRY="${REG_COPY}" argv_for "")"
case " ${RESOLVED_ARGV} " in
  *" -f compose/community/appliance-ai-guard.yml "*) ;;
  *) echo "FAIL: resolved set holds ai_guard but the argv lacks the overlay (no module override)" >&2; exit 1 ;;
esac
[[ -z "${SWG_MODULES_ENABLED:-}" ]] || { echo "FAIL: this case must run with SWG_MODULES_ENABLED unset" >&2; exit 1; }
RESOLVED_MODS="$(AMASTAN_MODULES_REGISTRY="${REG_COPY}" AMASTAN_COMMUNITY_PACK=community AMASTAN_COMMUNITY_MODULES="" amastan_community_modules_enabled)"
case ",${RESOLVED_MODS}," in
  *,ai_guard,*) ;;
  *) echo "FAIL: amastan_community_modules_enabled lacks ai_guard: ${RESOLVED_MODS}" >&2; exit 1 ;;
esac
case ",${RESOLVED_MODS}," in *,core,*) ;; *) echo "FAIL: resolved list lacks core: ${RESOLVED_MODS}" >&2; exit 1 ;; esac
case " $(AMASTAN_MODULES_REGISTRY="${REG_COPY}" argv_for "" lite) " in
  *appliance-ai-guard.yml*) echo "FAIL: Lite got the overlay from a registry with ai_guard on" >&2; exit 1 ;;
esac
# Shipped defaults: no override, no overlay.
case " $(argv_for "") " in *appliance-ai-guard.yml*) echo "FAIL: shipped defaults include the overlay" >&2; exit 1 ;; esac
LITE_ON="$(render "core,ai_guard" lite)"
LITE_OFF="$(render "core" lite)"

OFF_JSON="${OFF}" ON_JSON="${ON}" LITE_ON_JSON="${LITE_ON}" LITE_OFF_JSON="${LITE_OFF}" SHA_JSON="${SHA_SET}" python3 -I - <<'PY'
import json, os

# envoy-a carries the rendered-config hash as a label (default "none" when not exported).
LABEL = "com.amastan.envoy-config-sha"
for name in ("OFF_JSON", "ON_JSON", "LITE_ON_JSON", "LITE_OFF_JSON"):
    labels = json.loads(os.environ[name])["services"]["envoy-a"].get("labels") or {}
    assert labels.get(LABEL) == "none", (name, labels)
sha = json.loads(os.environ["SHA_JSON"])["services"]["envoy-a"]
assert sha["labels"][LABEL] == "0123abcd", sha.get("labels")
assert sha["labels"].get("ai.swg.logs") == "swg-envoy-a", sha.get("labels")

off = json.loads(os.environ["OFF_JSON"])
cfg = json.loads(os.environ["ON_JSON"])
lite_on = json.loads(os.environ["LITE_ON_JSON"])
lite_off = json.loads(os.environ["LITE_OFF_JSON"])

# Lite pack with ai_guard named: no guard service, no guard network, and the services the
# overlay touches are exactly what Lite renders without the module.
assert "ai-guard" not in lite_on["services"], "Lite rendered an ai-guard service"
assert "ai-guard" not in lite_on.get("networks", {}), "Lite rendered the ai-guard network"
assert "ai-guard-sock" not in lite_on.get("volumes", {}), "Lite rendered the ai-guard socket volume"
for svc in ("envoy-a", "sidecar-a", "redis-master", "redis-replica"):
    assert lite_on["services"].get(svc) == lite_off["services"].get(svc), f"Lite {svc} changed by ai_guard"

# module off
assert "ai-guard" not in off["services"]
assert not any("/run/ai-guard" in str(v) for v in off["services"]["envoy-a"].get("volumes", []))
assert "aiguard" not in json.dumps(off["services"]["redis-master"])
assert "ai-guard" not in off.get("networks", {})

# module on
g = cfg["services"]["ai-guard"]
assert "ports" not in g and list(g["networks"]) == ["ai-guard"]
assert g["read_only"] is True and g["cap_drop"] == ["ALL"] and g["user"].startswith("10004:") and g["mem_limit"] in ("1g", "1073741824")
assert g["dns"] == ["127.0.0.1"]
assert not g.get("privileged")
assert cfg["networks"]["ai-guard"]["internal"] is True
assert "ai-guard" not in cfg["services"]["envoy-a"]["networks"]
mounts = sorted(s for s, v in cfg["services"].items() if any(m.get("source") == "ai-guard-sock" for m in v.get("volumes", [])))
assert mounts == ["ai-guard", "envoy-a"], mounts
on_net = sorted(s for s, v in cfg["services"].items() if "ai-guard" in v.get("networks", {}))
assert on_net == ["ai-guard", "redis-master", "sidecar-a"], on_net
assert set(g["environment"]) == {"AI_GUARD_WORKERS", "AI_GUARD_SIDECAR_URL", "AI_GUARD_INTERNAL_TOKEN", "AI_GUARD_REDIS_URL", "AI_GUARD_SELFCHECK_HOSTS"}  # no other secret reaches the guard
# Redis requirepass + ACL + maxmemory via wrappers (W3-K F-188 + W3-P F-031), not bare
# `sh -c exec redis-server … --requirepass` argv. Same properties as before, asserted against
# the wrapper form: command/volumes point at maxmemory → requirepass; conf script writes
# appendonly, requirepass, and the read-only aiguard ACL; replica gets REDIS_REPLICAOF.
# Read-only (final wave m2): the guard never writes Redis, so it gets GET on its two key patterns and no write.
from pathlib import Path
_ROOT = Path(".")  # script cds to the repo root before the render
_REQUIREPASS = (_ROOT / "scripts/runtime/redis-with-requirepass.sh").read_text(encoding="utf-8")
_MAXMEM = (_ROOT / "scripts/appliance/stack-prepare/redis-with-maxmemory.sh").read_text(encoding="utf-8")
assert "appendonly yes" in _REQUIREPASS
assert "requirepass" in _REQUIREPASS and "REDIS_PASSWORD" in _REQUIREPASS
# Conf form of the former argv ACL (key patterns + commands; %R~ became ~ with +get-only in W3-K).
assert "user aiguard on" in _REQUIREPASS
assert "~ai:policy:version" in _REQUIREPASS
assert "~tenant:*:swg:source_by_ip:*" in _REQUIREPASS
assert "+get" in _REQUIREPASS and "+ping" in _REQUIREPASS and "+hello" in _REQUIREPASS
assert "+auth" in _REQUIREPASS and "+client|setinfo" in _REQUIREPASS and "+client|setname" in _REQUIREPASS
assert _REQUIREPASS.count("user aiguard") == 1
assert "maxmemory" in _MAXMEM and "volatile-lru" in _MAXMEM
assert "redis-with-requirepass.sh" in _MAXMEM
# redis-replica is ha-only (compose/layout/standard.yml), so the Community render has the master only.
assert "redis-master" in cfg["services"]
for svc in ("redis-master", "redis-replica"):
    if svc not in cfg["services"]:
        continue
    argv = cfg["services"][svc]["command"]
    assert argv == ["/bin/sh", "/redis-with-maxmemory.sh"], (svc, argv)
    vols = cfg["services"][svc].get("volumes") or []
    # compose config may resolve sources; accept by target mount path.
    mount_targets = {v.get("target") for v in vols if isinstance(v, dict)} | {
        (v.split(":")[1] if isinstance(v, str) and ":" in v else None) for v in vols
    }
    assert "/redis-with-maxmemory.sh" in mount_targets, (svc, vols)
    assert "/redis-with-requirepass.sh" in mount_targets, (svc, vols)
    env = cfg["services"][svc].get("environment") or {}
    if isinstance(env, list):
        env = dict(item.split("=", 1) for item in env if isinstance(item, str) and "=" in item)
    assert "AI_GUARD_REDIS_PASSWORD" in env, (svc, sorted(env))
    assert "REDISCLI_AUTH" in env, (svc, sorted(env))
if "redis-replica" in cfg["services"]:
    renv = cfg["services"]["redis-replica"].get("environment") or {}
    if isinstance(renv, list):
        renv = dict(item.split("=", 1) for item in renv if isinstance(item, str) and "=" in item)
    assert renv.get("REDIS_REPLICAOF") == "redis-master 6379", renv
    assert "replicaof" in _REQUIREPASS and "masterauth" in _REQUIREPASS
# the guard network: internal, isolated gateway, the fixed /29, no IPv6
net = cfg["networks"]["ai-guard"]
assert net["internal"] is True
assert net.get("driver_opts", {}).get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated", net
assert [c["subnet"] for c in net["ipam"]["config"]] == ["172.31.3.0/29"], net
assert net.get("enable_ipv6") is False, net
# the services the overlay touches differ from the module-off render only where the overlay says
for svc in ("envoy-a", "sidecar-a"):
    on_s, off_s = dict(cfg["services"][svc]), dict(off["services"][svc])
    if svc == "envoy-a":
        off_vols = off_s.pop("volumes", [])
        extra = [v for v in on_s.pop("volumes", []) if v not in off_vols]
        assert [(v["source"], v["target"], v.get("read_only")) for v in extra] == [("ai-guard-sock", "/run/ai-guard", True)], extra
    else:
        on_env, off_env = dict(on_s.pop("environment", {})), dict(off_s.pop("environment", {}))
        # never print the environment: it holds the token and the drill key (secrets rule)
        assert on_env.pop("AI_GUARD_INTERNAL_TOKEN") and "AI_DRILL_KEY" in on_env, "sidecar-a lacks the token or the drill key"
        on_env.pop("AI_DRILL_KEY")             # the leak-drill key (Plan 5 Task 9), empty in this fixture
        assert on_env == off_env, "sidecar-a env differs beyond the token and the drill key"
        assert set(on_s.pop("networks", {})) - set(off_s.pop("networks", {})) == {"ai-guard"}
    assert on_s == off_s, f"{svc} differs from the module-off render beyond the overlay"
print("OK: ai-guard compose overlay")
PY
