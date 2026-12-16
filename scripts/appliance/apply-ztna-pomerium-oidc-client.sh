#!/usr/bin/env bash
# ForceCommand-safe: ensure Keycloak confidential client "pomerium" + inject secret.
# Secrets go only into untracked runtime config (data/pomerium/) or the 0600 secrets
# dir — never into tracked config/pomerium/config.yaml.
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

SECRETS_DIR="${POMERIUM_SECRETS_DIR:-config/pomerium/secrets}"
SEC=""
if [[ -f "${SECRETS_DIR}/oidc_client_secret" ]]; then
  SEC="$(tr -d '\n' < "${SECRETS_DIR}/oidc_client_secret")"
elif [[ -f config/pomerium/oidc-client-secret ]]; then
  SEC="$(tr -d '\n' < config/pomerium/oidc-client-secret)"
fi
if [[ -z "${SEC}" ]]; then
  echo "ERROR: missing OIDC client secret under ${SECRETS_DIR}/ or config/pomerium/oidc-client-secret" >&2
  exit 1
fi
export SEC SECRETS_DIR
python3 - <<'PY'
from pathlib import Path
import os, re, tempfile, subprocess, shutil

sec = os.environ["SEC"]
runtime = Path("data/pomerium/config.yaml")
template = Path("config/pomerium/config.yaml")

def write_cfg(p: Path, t: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(t, encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
        os.chmod(p, 0o600)
        print("secret injected", p)
        return
    except PermissionError:
        pass
    tmp = tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
    tmp.write(t)
    tmp.close()
    os.chmod(tmp.name, 0o600)
    subprocess.check_call([
        "docker", "run", "--rm",
        "-v", f"{p.parent.resolve()}:/out",
        "-v", f"{tmp.name}:/in/config.yaml:ro",
        "alpine", "sh", "-c",
        "cp /in/config.yaml /out/config.yaml && chmod 600 /out/config.yaml",
    ])
    print("secret injected via docker", p)

def read_cfg(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8")
    except PermissionError:
        out = subprocess.check_output([
            "docker", "run", "--rm", "-v", f"{p.parent.resolve()}:/out:ro",
            "alpine", "cat", f"/out/{p.name}",
        ])
        return out.decode("utf-8")

# Never mutate the tracked template. Seed runtime from template if needed.
if not runtime.is_file():
    if not template.is_file():
        raise SystemExit("missing data/pomerium/config.yaml and tracked template")
    runtime.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(template, runtime)
    os.chmod(runtime, 0o600)

t = read_cfg(runtime)
t = re.sub(r'(?m)^idp_client_secret:\s*.*$', f'idp_client_secret: "{sec}"', t)
write_cfg(runtime, t)
# Assert tracked template was not rewritten with the live secret.
tracked = template.read_text(encoding="utf-8") if template.is_file() else ""
if sec and sec in tracked:
    raise SystemExit("refusing: secret leaked into tracked config/pomerium/config.yaml")
PY
echo "pomerium OIDC client OK"
