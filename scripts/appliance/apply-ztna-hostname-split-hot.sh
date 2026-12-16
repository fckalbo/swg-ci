#!/usr/bin/env bash
# ForceCommand-safe: Pomerium authenticate vs app on distinct hostnames (same DATA IP).
# Port-only split still failed to set _amastan_ztna session cookie (redirect loop).
# Hostnames: ztna-auth.lab (OIDC) + ztna-app.lab (timesheets) → DATA:8445
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  DATA_IP="${SWG_DATA_IP:-$DATA_IP}"; MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
AUTH_HOST="ztna-auth.lab"
APP_HOST="ztna-app.lab"
AUTH_URL="https://${AUTH_HOST}:8445"
APP_URL="https://${APP_HOST}:8445"
ISSUER="http://${MGMT_IP}:8090/realms/ai-swg"
export DATA_IP AUTH_HOST APP_HOST AUTH_URL APP_URL ISSUER
export POMERIUM_AUTH_HOST="$AUTH_HOST" POMERIUM_APP_HOST="$APP_HOST"
export POMERIUM_AUTH_PORT=8445 POMERIUM_APP_PORT=8445

echo "==> regenerate Pomerium TLS with DNS SANs (${AUTH_HOST}, ${APP_HOST})"
mkdir -p config/pomerium/tls
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout config/pomerium/tls/tls.key \
  -out config/pomerium/tls/tls.crt \
  -days 825 \
  -subj "/CN=amastan-pomerium-lab/O=Amastan Lab" \
  -addext "subjectAltName=IP:${DATA_IP},DNS:${AUTH_HOST},DNS:${APP_HOST},DNS:localhost" \
  2>/dev/null
chmod 600 config/pomerium/tls/tls.key

echo "==> Keycloak redirects for auth+app hosts"
PASS="${KEYCLOAK_ADMIN_PASSWORD:-${KEYCLOAK_MASTER_PASSWORD:-}}"
if [[ -z "${PASS}" ]]; then
  echo "ERROR: set KEYCLOAK_ADMIN_PASSWORD (or KEYCLOAK_MASTER_PASSWORD)" >&2
  exit 1
fi
# F-133: Keycloak admin password via env (never --master-password on argv).
export KEYCLOAK_ADMIN_PASSWORD="$PASS"
python3 ./scripts/identity/keycloak_configure_pomerium.py \
  --base-url "http://127.0.0.1:8090" \
  --data-ip "$DATA_IP"

echo "==> ensure per-box Pomerium secrets (fail closed if missing after mint)"
./scripts/appliance/ensure-pomerium-secrets.sh
SECRETS_DIR="${POMERIUM_SECRETS_DIR:-config/pomerium/secrets}"
for f in shared_secret cookie_secret oidc_client_secret; do
  [[ -s "${SECRETS_DIR}/${f}" ]] || { echo "ERROR: missing ${SECRETS_DIR}/${f}" >&2; exit 1; }
done
export SECRETS_DIR

echo "==> write Pomerium config (hostname split)"
python3 - <<'PY'
from pathlib import Path
import os, re, tempfile, subprocess

auth_url=os.environ["AUTH_URL"]; app_url=os.environ["APP_URL"]
issuer=os.environ["ISSUER"]
secrets_dir=Path(os.environ["SECRETS_DIR"])

def read_secret(name: str) -> str:
    path = secrets_dir / name
    val = path.read_text(encoding="utf-8").strip()
    if not val or len(val) < 24:
        raise SystemExit(f"pomerium_secrets_missing:{name}")
    return val

shared = read_secret("shared_secret")
cookie = read_secret("cookie_secret")
sec = read_secret("oidc_client_secret")

def read_cfg(p: Path) -> str:
    try: return p.read_text(encoding="utf-8")
    except PermissionError:
        return subprocess.check_output(["docker","run","--rm","-v",f"{p.parent.resolve()}:/out:ro","alpine","cat",f"/out/{p.name}"]).decode()

def write_cfg(p: Path, t: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(t, encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
        os.chmod(p, 0o600)
        print("updated", p)
        return
    except PermissionError:
        pass
    tmp=tempfile.NamedTemporaryFile("w",delete=False,encoding="utf-8"); tmp.write(t); tmp.close()
    os.chmod(tmp.name, 0o600)
    subprocess.check_call(["docker","run","--rm","-v",f"{p.parent.resolve()}:/out","-v",f"{tmp.name}:/in/config.yaml:ro","alpine","sh","-c","cp /in/config.yaml /out/config.yaml && chmod 600 /out/config.yaml"])
    print("updated via docker", p)

# Lab Strong* allowlist — do not scrape leftover matrix emails into the live route.
users_email=["ztna.member@corp.amastan.local"]
users_sam=["ztna.member"]
try:
    old=read_cfg(Path("data/pomerium/config.yaml"))
    # Keep only ztna.member* already present (ignore matrix leftovers).
    for m in re.findall(r'(?m)^\s+-\s+"(ztna\.member(?:@[^"]+)?)"\s*$', old):
        if "@" in m and m not in users_email:
            users_email.append(m)
        elif "@" not in m and m not in users_sam:
            users_sam.append(m)
except Exception:
    pass

route_users=""
if users_email:
    route_users += "    allowed_users:\n" + "".join(f'      - "{u}"\n' for u in users_email)
if users_sam:
    route_users += "    allowed_idp_claims:\n      preferred_username:\n" + "".join(f'        - "{u}"\n' for u in users_sam)

cfg=f'''address: ":443"
certificate_file: "/pomerium/tls/tls.crt"
certificate_key_file: "/pomerium/tls/tls.key"
authenticate_service_url: "{auth_url}"
shared_secret: "{shared}"
cookie_secret: "{cookie}"
idp_provider: oidc
idp_provider_url: "{issuer}"
idp_client_id: pomerium
idp_client_secret: "{sec}"
cookie_name: "_amastan_ztna"
cookie_expire: 1h

routes:
  - from: "{app_url}"
    to: "http://ztna-demo-app:80"
    pass_identity_headers: true
{route_users}'''
# Template stays placeholder-only; live rendered config goes under data/pomerium/.
write_cfg(Path("data/pomerium/config.yaml"), cfg)
print("wrote hostname-split config auth=", auth_url, "app=", app_url)
print("sams", users_sam, "emails", users_email)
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

echo "==> recreate pomerium (pick up TLS + config)"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate pomerium
sleep 6

echo "==> probe with curl --resolve"
CODE="$(curl -sk --resolve "${APP_HOST}:8445:${DATA_IP}" --resolve "${AUTH_HOST}:8445:${DATA_IP}" \
  -o /dev/null -w '%{http_code}' --max-redirs 0 "${APP_URL}/" || true)"
LOC="$(curl -sk --resolve "${APP_HOST}:8445:${DATA_IP}" --resolve "${AUTH_HOST}:8445:${DATA_IP}" \
  -D - -o /dev/null --max-redirs 0 "${APP_URL}/" 2>/dev/null | awk 'tolower($1)=="location:"{print $2}' | tr -d '\r' || true)"
echo "FACT app=${CODE} loc=${LOC}"
[[ "${LOC}" == *"${AUTH_HOST}"* ]] || echo "WARN: expected redirect to ${AUTH_HOST}"
echo "apply-ztna-hostname-split-hot: OK"
echo "CLIENT_HINT: add to hosts: ${DATA_IP} ${AUTH_HOST} ${APP_HOST}"
