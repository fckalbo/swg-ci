#!/usr/bin/env bash
# ForceCommand-safe: split Pomerium authenticate (:8446) from app proxy (:8445).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
  DATA_IP="${SWG_DATA_IP:-$DATA_IP}"
fi
AUTH_URL="https://${DATA_IP}:8446"
APP_URL="https://${DATA_IP}:8445"
ISSUER="http://${MGMT_IP}:8090/realms/ai-swg"
# Live secret only into untracked data/pomerium/ (never tracked config/pomerium/config.yaml).
SECRETS_DIR="${POMERIUM_SECRETS_DIR:-config/pomerium/secrets}"
SEC=""
if [[ -f "${SECRETS_DIR}/oidc_client_secret" ]]; then
  SEC="$(tr -d '\n' < "${SECRETS_DIR}/oidc_client_secret")"
elif [[ -f config/pomerium/oidc-client-secret ]]; then
  SEC="$(tr -d '\n' < config/pomerium/oidc-client-secret)"
fi
export DATA_IP AUTH_URL ISSUER SEC

echo "==> Keycloak pomerium client (8445+8446 redirects)"
"$ROOT/scripts/appliance/apply-ztna-pomerium-oidc-client.sh"

echo "==> rewrite Pomerium YAML authenticate=${AUTH_URL}"
python3 - <<'PY'
from pathlib import Path
import os, re, tempfile, subprocess

data, auth_url, issuer = os.environ["DATA_IP"], os.environ["AUTH_URL"], os.environ["ISSUER"]
sec = (os.environ.get("SEC") or "").strip()

def read_cfg(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8")
    except PermissionError:
        return subprocess.check_output([
            "docker", "run", "--rm", "-v", f"{p.parent.resolve()}:/out:ro",
            "alpine", "cat", f"/out/{p.name}",
        ]).decode()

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
    tmp = tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
    tmp.write(t); tmp.close()
    os.chmod(tmp.name, 0o600)
    subprocess.check_call([
        "docker", "run", "--rm",
        "-v", f"{p.parent.resolve()}:/out",
        "-v", f"{tmp.name}:/in/config.yaml:ro",
        "alpine", "sh", "-c", "cp /in/config.yaml /out/config.yaml && chmod 600 /out/config.yaml",
    ])
    print("updated via docker", p)

def fix_routes(text: str) -> str:
    """path→prefix; normalize from host to :8445; sAM→preferred_username claims."""
    lines = text.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r'^(\s+- from:\s*)"(.*)"\s*$', line)
        if m:
            indent, url = m.group(1), m.group(2)
            # strip path; force app port 8445
            m2 = re.match(r'^(https?://[^/]+)(/.*)?$', url)
            base = m2.group(1) if m2 else url
            path = (m2.group(2) or "").rstrip("/") if m2 else ""
            if path == "/":
                path = ""
            base = re.sub(r':8446$', ':8445', base)
            if re.match(r'^https?://[\d.]+$', base):
                base = f"{base}:8445"
            out.append(f'{indent}"{base}"')
            i += 1
            inserted = not path
            while i < len(lines):
                nxt = lines[i]
                if re.match(r'^\s+- from:', nxt) or (nxt.strip() and not nxt[0].isspace()):
                    break
                if re.match(r'^\s+prefix:', nxt):
                    inserted = True
                # skip old allowed_* — rebuilt below from users if present
                if re.match(r'^\s+allowed_(users|domains|idp_claims):\s*$', nxt):
                    # capture users for claim split
                    key = nxt.strip().rstrip(':')
                    i += 1
                    vals = []
                    while i < len(lines) and re.match(r'^\s+- ', lines[i]):
                        vm = re.match(r'^\s+-\s+"(.*)"\s*$', lines[i])
                        if vm: vals.append(vm.group(1))
                        i += 1
                    # nested map under idp_claims
                    while i < len(lines) and re.match(r'^\s{6,}\S', lines[i]):
                        i += 1
                    if key == "allowed_users":
                        emails = [u for u in vals if "@" in u]
                        sams = [u for u in vals if "@" not in u]
                        if emails:
                            out.append("    allowed_users:")
                            for u in emails:
                                out.append(f'      - "{u}"')
                        if sams:
                            out.append("    allowed_idp_claims:")
                            out.append("      preferred_username:")
                            for u in sams:
                                out.append(f'        - "{u}"')
                    elif key == "allowed_domains":
                        if vals:
                            out.append("    allowed_domains:")
                            for d in vals:
                                out.append(f'      - "{d}"')
                    # drop raw allowed_idp_claims (rebuilt from users)
                    continue
                out.append(nxt)
                if path and re.match(r'^\s+to:', nxt) and not inserted:
                    out.append(f'    prefix: "{path}"')
                    inserted = True
                i += 1
            if path and not inserted:
                out.append(f'    prefix: "{path}"')
            continue
        out.append(line)
        i += 1
    return "\n".join(out) + "\n"

# Runtime only — never rewrite tracked config/pomerium/config.yaml with secrets.
runtime = Path("data/pomerium/config.yaml")
template = Path("config/pomerium/config.yaml")
if not runtime.is_file():
    if template.is_file():
        runtime.parent.mkdir(parents=True, exist_ok=True)
        runtime.write_text(read_cfg(template), encoding="utf-8")
        os.chmod(runtime, 0o600)
    else:
        raise SystemExit("missing data/pomerium/config.yaml")
p = runtime
t = read_cfg(p)
t = re.sub(r'(?m)^authenticate_service_url:\s*.*$', f'authenticate_service_url: "{auth_url}"', t)
t = re.sub(r'(?m)^idp_provider_url:\s*.*$', f'idp_provider_url: "{issuer}"', t)
if sec:
    t = re.sub(r'(?m)^idp_client_secret:\s*.*$', f'idp_client_secret: "{sec}"', t)
t = fix_routes(t)
bad = re.findall(r'from:\s*"(https?://[^"]+/\S+)"', t)
if bad:
    raise SystemExit(f"still path-in-from: {bad}")
write_cfg(p, t)
if sec and template.is_file() and sec in template.read_text(encoding="utf-8"):
    raise SystemExit("refusing: secret leaked into tracked config/pomerium/config.yaml")
print("YAML OK auth=", auth_url)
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

echo "==> recreate pomerium (8445 app + 8446 auth)"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate pomerium
sleep 6

A="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 8 "${AUTH_URL}/.pomerium/" || true)"
B="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 8 --max-redirs 0 "${APP_URL}/" || true)"
LOC="$(curl -sk -D - -o /dev/null --max-redirs 0 "${APP_URL}/" 2>/dev/null | awk 'tolower($1)=="location:"{print $2}' | tr -d '\r' || true)"
echo "FACT auth8446=${A} app8445=${B} loc=${LOC}"
docker ps --format '{{.Names}} {{.Ports}}' | grep pomerium || true
[[ "${A}" != "000" && "${A}" != "500" ]] || {
  echo "FAIL authenticate :8446"; docker logs --tail 30 "$(docker ps -a --format '{{.Names}}' | grep pomerium | head -1)" >&2 || true; exit 1
}
[[ "${B}" != "000" && "${B}" != "500" ]] || { echo "FAIL app :8445"; exit 1; }
echo "apply-ztna-auth-split-hot: OK"
