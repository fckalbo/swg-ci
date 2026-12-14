#!/usr/bin/env bash
# ForceCommand-safe: ensure Keycloak confidential client "pomerium" + inject secret.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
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

if [[ -f config/pomerium/oidc-client-secret ]]; then
  SEC="$(tr -d '\n' < config/pomerium/oidc-client-secret)"
  export SEC DATA_IP
  python3 - <<'PY'
from pathlib import Path
import os, re, tempfile, subprocess
sec=os.environ["SEC"]

def write_cfg(p: Path, t: str) -> None:
    try:
        p.write_text(t, encoding="utf-8")
        print("secret injected", p)
        return
    except PermissionError:
        pass
    tmp=tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
    tmp.write(t); tmp.close()
    subprocess.check_call([
        "docker","run","--rm",
        "-v", f"{p.parent.resolve()}:/out",
        "-v", f"{tmp.name}:/in/config.yaml:ro",
        "alpine","sh","-c","cp /in/config.yaml /out/config.yaml && chmod 644 /out/config.yaml",
    ])
    print("secret injected via docker", p)

def read_cfg(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8")
    except PermissionError:
        out=subprocess.check_output([
            "docker","run","--rm","-v",f"{p.parent.resolve()}:/out:ro",
            "alpine","cat",f"/out/{p.name}",
        ])
        return out.decode("utf-8")

for rel in ("data/pomerium/config.yaml","config/pomerium/config.yaml"):
    p=Path(rel)
    if not p.is_file():
        continue
    t=read_cfg(p)
    t=re.sub(r'(?m)^idp_client_secret:\s*.*$', f'idp_client_secret: "{sec}"', t)
    write_cfg(p, t)
PY
fi
echo "pomerium OIDC client OK"
