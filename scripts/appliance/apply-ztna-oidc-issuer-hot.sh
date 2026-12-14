#!/usr/bin/env bash
# ForceCommand-safe: align Pomerium idp_provider_url with Keycloak public issuer
# and rewrite path-in-from routes to prefix (Pomerium v0.28).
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
ISSUER="http://${MGMT_IP}:8090/realms/ai-swg"
SEC=""
[[ -f config/pomerium/oidc-client-secret ]] && SEC="$(tr -d '\n' < config/pomerium/oidc-client-secret)"
export MGMT_IP DATA_IP ISSUER SEC

echo "==> rewrite Pomerium YAML issuer=${ISSUER} + path→prefix"
python3 - <<'PY'
from pathlib import Path
import os, re, tempfile, subprocess
from urllib.parse import urlsplit, urlunsplit

mgmt, data, issuer = os.environ["MGMT_IP"], os.environ["DATA_IP"], os.environ["ISSUER"]
sec = (os.environ.get("SEC") or "").strip()

def read_cfg(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8")
    except PermissionError:
        return subprocess.check_output([
            "docker", "run", "--rm",
            "-v", f"{p.parent.resolve()}:/out:ro",
            "alpine", "cat", f"/out/{p.name}",
        ]).decode("utf-8")

def write_cfg(p: Path, t: str) -> None:
    try:
        p.write_text(t, encoding="utf-8")
        print("updated", p)
        return
    except PermissionError:
        pass
    tmp = tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
    tmp.write(t); tmp.close()
    subprocess.check_call([
        "docker", "run", "--rm",
        "-v", f"{p.parent.resolve()}:/out",
        "-v", f"{tmp.name}:/in/config.yaml:ro",
        "alpine", "sh", "-c", "cp /in/config.yaml /out/config.yaml && chmod 644 /out/config.yaml",
    ])
    print("updated via docker", p)

def fix_path_from(text: str) -> str:
    """Move path component of ``from`` into ``prefix`` field."""
    out: list[str] = []
    i = 0
    lines = text.splitlines()
    while i < len(lines):
        line = lines[i]
        m = re.match(r'^(\s+- from:\s*)"(.*)"\s*$', line)
        if not m:
            out.append(line)
            i += 1
            continue
        indent, url = m.group(1), m.group(2)
        parts = urlsplit(url)
        path = (parts.path or "").rstrip("/")
        if not path or path == "/":
            out.append(line)
            i += 1
            continue
        base = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        out.append(f'{indent}"{base}"')
        i += 1
        inserted = False
        # consume rest of this route entry
        while i < len(lines):
            nxt = lines[i]
            if re.match(r'^\s+- from:', nxt) or (nxt.strip() and not nxt[0].isspace()):
                break
            if re.match(r'^\s+prefix:', nxt):
                inserted = True
            out.append(nxt)
            if re.match(r'^\s+to:', nxt) and not inserted:
                out.append(f'    prefix: "{path}"')
                inserted = True
            i += 1
        if not inserted:
            out.append(f'    prefix: "{path}"')
    return "\n".join(out) + "\n"

for rel in ("config/pomerium/config.yaml", "data/pomerium/config.yaml"):
    p = Path(rel)
    if not p.is_file():
        print("skip", rel)
        continue
    t = read_cfg(p)
    t = re.sub(r'(?m)^idp_provider_url:\s*.*$', f'idp_provider_url: "{issuer}"', t)
    t = re.sub(r'(?m)^authenticate_service_url:\s*.*$', f'authenticate_service_url: "https://{data}:8445"', t)
    if sec:
        t = re.sub(r'(?m)^idp_client_secret:\s*.*$', f'idp_client_secret: "{sec}"', t)
    t = fix_path_from(t)
    bad = re.findall(r'from:\s*"(https?://[^"]+/\S+)"', t)
    if bad:
        raise SystemExit(f"still path-in-from: {bad}")
    write_cfg(p, t)
print("YAML OK")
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

echo "==> recreate pomerium (HA compose)"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate pomerium
sleep 6

CODE="$(curl -sk -o /tmp/ztna-oidc-probe.body -w '%{http_code}' --connect-timeout 8 "https://${DATA_IP}:8445/.pomerium/" || true)"
[[ -n "${CODE}" ]] || CODE="000"
echo "FACT /.pomerium/ => ${CODE}"
if [[ "${CODE}" == "500" || "${CODE}" == "000" ]]; then
  echo "FAIL: Pomerium unhealthy code=${CODE}" >&2
  docker logs --tail 30 "$(docker ps -a --format '{{.Names}}' | grep pomerium | head -1)" >&2 || true
  exit 1
fi
echo "apply-ztna-oidc-issuer-hot: OK (code=${CODE})"
