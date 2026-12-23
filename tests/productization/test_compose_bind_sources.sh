#!/usr/bin/env bash
# Every bind-mount source the Community compose argv uses must either ship in the
# image (packaging/image/amastan-source-paths.txt, via git archive) or be created
# on the appliance before compose up (CREATED list below). r1-rc8 review B5/B7:
# compose `config -q` validates syntax only, so missing mounts reached the image.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REF="${1:-HEAD}"
# Under AMASTAN_REQUIRE_LIVE=1 a missing docker CLI or compose plugin is FAIL
# (plain message, non-zero). Without the gate, soft-SKIP exit 0 remains.
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  if [[ "${AMASTAN_REQUIRE_LIVE:-}" == "1" ]]; then
    echo "FAIL: AMASTAN_REQUIRE_LIVE=1 but docker compose is not available" >&2
    exit 1
  fi
  echo "SKIP: docker compose not available"
  exit 0
fi

# Paths (relative to /opt/amastan) created on the appliance before compose up:
# Setup Apply (stack-dotenv-install, EnsureJWTKeypair, goblin-render-env) or
# amastan-stack-up's prepare step. Keep in step with those writers.
CREATED=(
  .env
  config/jwt
  config/goblin
  run/goblin-fw
  secrets/cert-rotator.env
  secrets/sidecar.env
  secrets/mongodb.env
)
[[ -f "$ROOT/tests/productization/compose-bind-created.txt" ]] && mapfile -t -O "${#CREATED[@]}" CREATED < <(grep -v '^\s*#' "$ROOT/tests/productization/compose-bind-created.txt" | sed '/^\s*$/d')

work="$(mktemp -d "${TMPDIR:-/tmp}/bindsrc.XXXXXX")"; trap 'rm -rf "$work"' EXIT
tree="$work/opt-amastan"; mkdir -p "$tree"
# shellcheck source=/dev/null
source "$ROOT/scripts/productization/image/lib-amastan-source-archive.sh"
mapfile -t paths < <(REPO_ROOT="$ROOT" amastan_source_archive_paths)
git -C "$ROOT" archive --format=tar "$REF" "${paths[@]}" | tar -x -C "$tree"
mkdir -p "$tree/secrets"
# Every per-service secrets file stack-prepare writes before the first compose call (W3-K
# added the content workers' files, W9-1 siem-exporter's); compose refuses to render while one
# is missing.
for f in cert-rotator.env sidecar.env mongodb.env keycloak.env keycloak-db.env \
  dlp-engine.env dlp-worker.env saas-posture-worker.env mail-engine.env siem-exporter.env; do
  : >"$tree/secrets/$f"
  chmod 600 "$tree/secrets/$f" 2>/dev/null || true
done

gob="$work/etc-amastan-goblin"; mkdir -p "$gob/fw"
for f in appliance.env tls.crt tls.key turn.secret; do : >"$gob/$f"; done
env_file="$work/env"
{
  printf 'SWG_MGMT_IP=10.0.2.15\nSWG_DATA_IP=10.0.3.15\nADMIN_PASSWORD_HASH=x\nAMASTAN_PRODUCT_IMAGE_TAG=x\n'
  cat "$tree/config/sku/community.env"; echo
  printf 'GOBLIN_ENV_FILE=%s\nGOBLIN_TLS_CERT_HOST=%s\nGOBLIN_TLS_KEY_HOST=%s\nGOBLIN_TURN_SECRET_FILE_HOST=%s\nGOBLIN_FIREWALL_HOST_DIR_HOST=%s\n' \
    "$gob/appliance.env" "$gob/tls.crt" "$gob/tls.key" "$gob/turn.secret" "$gob/fw"
  printf 'GOBLIN_INSTANCE_ID=goblin-appliance-01\nGOBLIN_SESSION_IP_RANGE=172.30.0.128/25\nGOBLIN_DOCKER_GID=999\n'
  # Fixed addresses as render-appliance-env.sh writes them (checked against ip_range below).
  printf 'GOBLIN_HOP_CONTROL_IP=172.31.1.2\nGOBLIN_HOP_PROXY_IP=172.31.1.3\nGOBLIN_PROXY_IP=172.30.0.2\nGOBLIN_CONTROL_SESSIONS_IP=172.30.0.3\n'
} >"$env_file"
cp "$env_file" "$tree/.env"   # Apply installs /opt/amastan/.env (services use env_file: .env)

fail=0
for pack in lite community; do
  argv=$(cd "$tree" && AMASTAN_COMMUNITY_SKU_FILE="$tree/config/sku/community.env" AMASTAN_COMMUNITY_PACK=$pack \
    bash -c 'source scripts/release/lib-community-compose.sh && amastan_community_compose_argv' 2>/dev/null)
  # shellcheck disable=SC2086
  (cd "$tree" && $argv --env-file "$env_file" config --format json 2>"$work/err") >"$work/$pack.json" \
    || { echo "FAIL [$pack]: compose config: $(grep -v 'is not set' "$work/err" | head -3)"; fail=1; continue; }
  missing=$(python3 - "$work/$pack.json" "$tree" "${CREATED[@]}" <<'PY'
import json, os, sys
cfg, tree, created = sys.argv[1], sys.argv[2], sys.argv[3:]
doc = json.load(open(cfg))
out = set()
for name, svc in (doc.get("services") or {}).items():
    for v in svc.get("volumes") or []:
        if v.get("type") != "bind":
            continue
        src = v.get("source", "")
        if not src.startswith(tree + "/"):
            continue  # host paths outside /opt/amastan (Goblin dir, docker.sock) are checked elsewhere
        rel = os.path.relpath(src, tree)
        if os.path.exists(src):
            continue
        if any(rel == c or rel.startswith(c.rstrip("/") + "/") for c in created):
            continue
        out.add(f"{rel}  (service {name} -> {v.get('target')})")
print("\n".join(sorted(out)))
PY
)
  # Runtime invariants that `compose config` accepts but the appliance trips on (r1-rc9):
  #  - PROMETHEUS_MULTIPROC_DIR must be a tmpfs or volume (gunicorn exits without it);
  #  - a one-shot that runs mongosh needs >= 192 MiB (64m OOM-killed every ping).
  bad=$(python3 - "$work/$pack.json" "$pack" <<'PY2'
import json, sys
doc = json.load(open(sys.argv[1]))
pack = sys.argv[2]
out = []
# Edition licence (rc10/rc11: "licence missing"): Community activates the shipped
# token on sidecar-a; Lite must not receive it.
senv = ((doc.get("services") or {}).get("sidecar-a") or {}).get("environment") or {}
# rc15: SWG_LICENSE_AUTO_ACTIVATE is refused in production (the sidecar never started);
# the shipped token is activated with SWG_LICENSE_ACTIVATE_SHIPPED.
auto = str(senv.get("SWG_LICENSE_AUTO_ACTIVATE", "")).lower() == "true"
shipped = str(senv.get("SWG_LICENSE_ACTIVATE_SHIPPED", "")).lower() == "true"
if auto:
    out.append("sidecar-a: SWG_LICENSE_AUTO_ACTIVATE=true is refused in production (use SWG_LICENSE_ACTIVATE_SHIPPED)")
if pack == "community" and not (shipped and "SWG_LICENSE_KEY" in senv):
    out.append("sidecar-a: Community must pass SWG_LICENSE_KEY and SWG_LICENSE_ACTIVATE_SHIPPED=true")
if pack == "lite" and (shipped or senv.get("SWG_LICENSE_KEY")):
    out.append("sidecar-a: Lite must not activate the Community licence")
# AI per edition (rc11: Lite had no AI service but still called it and blocked every site).
has_ai = "triton" in (doc.get("services") or {})
ml_off = str(senv.get("SWG_ML_DISABLED", "")).lower() in ("1", "true", "yes")
if has_ai == ml_off:
    out.append(f"sidecar-a: AI service present={has_ai} but SWG_ML_DISABLED={ml_off}: they must be opposite")
if pack == "lite" and has_ai:
    out.append("Lite must not run the AI service (plan D1)")
if pack == "community" and not has_ai:
    out.append("Community must run the AI service")
for name, svc in sorted((doc.get("services") or {}).items()):
    env = svc.get("environment") or {}
    d = env.get("PROMETHEUS_MULTIPROC_DIR")
    if not d and "amastan/sidecar:" in (svc.get("image") or ""):
        d = "/tmp/prom-multiproc"  # set by sidecar/Dockerfile ENV (rc13: email-ingester crashed)
    if d:
        tm = [t.split(":")[0] for t in (svc.get("tmpfs") or [])]
        vols = [v.get("target") for v in (svc.get("volumes") or [])]
        if d not in tm and d not in vols:
            out.append(f"{name}: PROMETHEUS_MULTIPROC_DIR={d} has no tmpfs or volume")
    cmd = json.dumps([svc.get("entrypoint"), svc.get("command"), svc.get("healthcheck", {}).get("test") if name.endswith("-init") else None])
    lim = svc.get("mem_limit")
    if "mongo-rs-init" in cmd or (name.endswith("-init") and "mongosh" in cmd):
        if lim and int(lim) < 192 * 1024 * 1024:
            out.append(f"{name}: runs mongosh with mem_limit {int(lim)//1048576}m (< 192m)")
# Paths goblin-control hands to the host Docker daemon as bind sources for session
# containers (start-URL policy overlays) must exist on the host at the same path:
# a named volume there made every remote-browser session fail on rc13.
gc = (doc.get("services") or {}).get("goblin-control")
if gc:
    state = ((gc.get("environment") or {}).get("GOBLIN_STATE_DIR") or "/data/var").rstrip("/")
    want = state + "/start-url-overlays"
    vols = [v for v in gc.get("volumes") or [] if v.get("target") == want]
    if not vols or vols[0].get("type") != "bind" or vols[0].get("source") != want:
        out.append(f"goblin-control: {want} must be a host bind at the same path (Goblin passes it to Docker as a bind source)")
import ipaddress
nets = doc.get("networks") or {}
for name, svc in sorted((doc.get("services") or {}).items()):
    for net, cfg in (svc.get("networks") or {}).items():
        ip = (cfg or {}).get("ipv4_address")
        if not ip:
            continue
        ranges = [c.get("ip_range") for c in ((nets.get(net) or {}).get("ipam") or {}).get("config") or []]
        if not any(ranges):
            out.append(f"{name}: fixed {ip} on {net}, which has no ip_range (a container started earlier can take it)")
        elif any(r and ipaddress.ip_address(ip) in ipaddress.ip_network(r) for r in ranges):
            out.append(f"{name}: fixed {ip} lies inside the dynamic ip_range of {net}")
print("\n".join(out))
PY2
)
  if [[ -n $bad ]]; then
    echo "FAIL [$pack]: runtime invariants:"
    printf '%s\n' "$bad" | sed 's/^/  /'
    fail=1
  fi
  if [[ -n $missing ]]; then
    echo "FAIL [$pack]: bind-mount sources neither shipped nor created before compose up:"
    printf '  %s\n' "$missing"
    fail=1
  else
    echo "PASS [$pack]: every bind-mount source ships or is created before compose up"
  fi
done
exit "$fail"
