#!/usr/bin/env bash
# ForceCommand-safe: for timesheets route, map bare sAM allowed_users into
# allowed_idp_claims.preferred_username (LDAP-fed users often lack email).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
python3 - <<'PY'
from pathlib import Path
import re, tempfile, subprocess

def read_cfg(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8")
    except PermissionError:
        return subprocess.check_output([
            "docker","run","--rm","-v",f"{p.parent.resolve()}:/out:ro",
            "alpine","cat",f"/out/{p.name}",
        ]).decode()

def write_cfg(p: Path, t: str) -> None:
    # Owner-only (0600) from the first byte, atomic rename; scripts/appliance/lib/secret_write.py.
    import sys as _sys
    _sys.path.insert(0, "scripts/appliance/lib")
    from secret_write import write_secret_file
    how = write_secret_file(p, t)
    print("updated" if how == "direct" else "updated via docker", p)

p=Path("data/pomerium/config.yaml")
t=read_cfg(p)
# Extract allowed_users block(s) and split email vs sAM into claims
lines=t.splitlines()
out=[]
i=0
while i < len(lines):
    line=lines[i]
    if re.match(r'^\s+allowed_users:\s*$', line):
        users=[]
        i+=1
        while i < len(lines) and re.match(r'^\s+-\s+"', lines[i]):
            m=re.match(r'^\s+-\s+"(.*)"\s*$', lines[i])
            if m: users.append(m.group(1))
            i+=1
        emails=[u for u in users if "@" in u]
        sams=[u for u in users if "@" not in u]
        if emails:
            out.append("    allowed_users:")
            for u in emails:
                out.append(f'      - "{u}"')
        if sams:
            out.append("    allowed_idp_claims:")
            out.append("      preferred_username:")
            for u in sams:
                out.append(f'        - "{u}"')
        continue
    out.append(line)
    i+=1
fixed="\n".join(out)+"\n"
write_cfg(p, fixed)
print("claim match rewrite done; sams present=", "preferred_username:" in fixed)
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
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate pomerium
sleep 5
CODE="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 8 https://192.168.122.79:8445/.pomerium/ || true)"
echo "FACT /.pomerium/ => ${CODE}"
[[ "${CODE}" != "000" && "${CODE}" != "500" ]] || exit 1
echo "apply-ztna-pomerium-claim-match-hot: OK"
