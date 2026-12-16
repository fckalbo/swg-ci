#!/usr/bin/env bash
# ForceCommand-safe: M2 PR8 Pomerium private apps (sidecar + admin-ui + pomerium).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

./scripts/appliance/ensure-admin-dev-password-env.sh
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
fi

export FF_ZTNA_ENABLED="${FF_ZTNA_ENABLED:-true}"
export FF_CORRELATOR_ENABLED="${FF_CORRELATOR_ENABLED:-true}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"

mkdir -p data/pomerium config/pomerium/tls
if [[ ! -f config/pomerium/tls/tls.crt || ! -f config/pomerium/tls/tls.key ]]; then
  echo "==> generate lab self-signed Pomerium TLS"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout config/pomerium/tls/tls.key \
    -out config/pomerium/tls/tls.crt \
    -days 825 \
    -subj "/CN=amastan-pomerium-lab/O=Amastan Lab" \
    -addext "subjectAltName=IP:${DATA_IP},DNS:localhost"
  chmod 600 config/pomerium/tls/tls.key
fi
echo "==> seed data/pomerium/config.yaml from template"
# The runtime file carries Pomerium secrets once rendered: owner-only from the first byte through
# scripts/appliance/lib/secret_write.py (root container when data/pomerium is root-owned).
python3 - "${DATA_IP}" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, "scripts/appliance/lib")
from secret_write import write_secret_file
text = Path("config/pomerium/config.yaml").read_text(encoding="utf-8").replace("192.168.122.79", sys.argv[1])
how = write_secret_file(Path("data/pomerium/config.yaml"), text)
print("seeded data/pomerium/config.yaml", how)
PY

HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)

echo "==> per-box Pomerium secrets (shared/cookie/OIDC)"
./scripts/appliance/ensure-pomerium-secrets.sh

echo "==> Keycloak Pomerium OIDC client (best-effort)"
KC_PASS="${KEYCLOAK_ADMIN_PASSWORD:-${KEYCLOAK_MASTER_PASSWORD:-}}"
if [[ -n "${KC_PASS}" ]]; then
  # F-133: Keycloak admin password via env (never --master-password on argv).
  export KEYCLOAK_ADMIN_PASSWORD="${KC_PASS}"
  python3 ./scripts/identity/keycloak_configure_pomerium.py \
    --base-url "http://127.0.0.1:8090" \
    --data-ip "${DATA_IP}" || echo "WARN: Keycloak pomerium client configure failed (retry later)"
else
  echo "WARN: KEYCLOAK_ADMIN_PASSWORD unset — skipping OIDC client configure (secrets already minted)"
fi

# Inject per-box secrets into live rendered config (never leave REPLACE_VIA_SECRETS placeholders).
SECRETS_DIR="${POMERIUM_SECRETS_DIR:-config/pomerium/secrets}"
export SECRETS_DIR SWG_DATA_IP="${DATA_IP}" SWG_MGMT_IP="${MGMT_IP:-${SWG_MGMT_IP:-}}"
python3 - <<'PY'
from pathlib import Path
import os, re
secrets_dir = Path(os.environ["SECRETS_DIR"])
def read_secret(name: str) -> str:
    path = secrets_dir / name
    if not path.is_file():
        raise SystemExit(f"pomerium_secrets_missing:{name}")
    val = path.read_text(encoding="utf-8").strip()
    if not val or len(val) < 24:
        raise SystemExit(f"pomerium_secrets_missing:{name}")
    return val
shared = read_secret("shared_secret")
cookie = read_secret("cookie_secret")
sec = read_secret("oidc_client_secret")
p = Path("data/pomerium/config.yaml")
t = p.read_text(encoding="utf-8") if p.is_file() else Path("config/pomerium/config.yaml").read_text(encoding="utf-8")
data_ip = os.environ.get("SWG_DATA_IP", "192.168.122.79")
mgmt_ip = os.environ.get("SWG_MGMT_IP", "192.168.122.78")
issuer = f"http://{mgmt_ip}:8090/realms/ai-swg"
t = re.sub(r'(?m)^shared_secret:\s*.*$', f'shared_secret: "{shared}"', t)
t = re.sub(r'(?m)^cookie_secret:\s*.*$', f'cookie_secret: "{cookie}"', t)
t = re.sub(r'(?m)^idp_client_secret:\s*.*$', f'idp_client_secret: "{sec}"', t)
t = re.sub(r'(?m)^idp_provider_url:\s*.*$', f'idp_provider_url: "{issuer}"', t)
t = t.replace("192.168.122.79", data_ip)
t = t.replace("REPLACE_MGMT_IP", mgmt_ip)
# Holds shared/cookie/idp_client secrets: owner-only (0600) from the first byte, atomic rename.
import sys
sys.path.insert(0, "scripts/appliance/lib")
from secret_write import write_secret_file
how = write_secret_file(p, t)
print("updated", p, "issuer", issuer, how)
PY

echo "==> build sidecar-a + admin-ui (M2 ztna)"
"${HA_COMPOSE[@]}" build sidecar-a admin-ui

echo "==> up ztna-demo-app + pomerium"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate ztna-demo-app
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate pomerium

echo "==> recreate sidecars + admin-ui"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-b sidecar-c sidecar-d || true

echo "deploy-m2-ztna: done (FF_ZTNA_ENABLED=${FF_ZTNA_ENABLED} DATA=${DATA_IP} MGMT=${MGMT_IP})"
