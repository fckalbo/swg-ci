#!/usr/bin/env bash
# ForceCommand-safe: temporarily allow any authenticated user on timesheets,
# login as ztna.member, expect whoami upstream. Restores claim policy after.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
# The config backup carries Pomerium secrets: a private 0700 dir, removed on exit.
POMERIUM_BACKUP_DIR="$(mktemp -d)"
export POMERIUM_BACKUP_DIR
echo "probe-ztna-allow-any-auth: config backup (owner-only) in $POMERIUM_BACKUP_DIR until restored"

python3 - <<'PY'
from pathlib import Path
import re, tempfile, subprocess

def read_cfg(p: Path) -> str:
    try: return p.read_text(encoding="utf-8")
    except PermissionError:
        return subprocess.check_output(["docker","run","--rm","-v",f"{p.parent.resolve()}:/out:ro","alpine","cat",f"/out/{p.name}"]).decode()

def write_cfg(p: Path, t: str) -> None:
    # Owner-only (0600) from the first byte, atomic rename; scripts/appliance/lib/secret_write.py.
    import sys as _sys
    _sys.path.insert(0, "scripts/appliance/lib")
    from secret_write import write_secret_file
    how = write_secret_file(p, t)
    print("updated" if how == "direct" else "updated via docker", p)

p=Path("data/pomerium/config.yaml")
t=read_cfg(p)
# Backup (secrets inside): owner-only file in the 0700 dir made by the shell, never /tmp.
import os
write_cfg(Path(os.environ["POMERIUM_BACKUP_DIR"]) / "config.yaml", t)
# Strip allowed_users / allowed_domains / allowed_idp_claims from routes → any authenticated
out=[]; skip_until_next_route_key=False
lines=t.splitlines()
i=0
while i < len(lines):
    line=lines[i]
    if re.match(r'^\s+allowed_(users|domains|idp_claims):\s*$', line):
        i+=1
        # skip nested list/map lines
        while i < len(lines) and re.match(r'^\s{6,}', lines[i]):
            i+=1
        continue
    out.append(line); i+=1
write_cfg(p, "\n".join(out)+"\n")
print("rewrote allow-any-authenticated")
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

USER=ztna.member PASS="${ZTNA_OIDC_PASS:-Lab!Pass2026#Xk9}" ./scripts/appliance/probe-ztna-oidc-session.sh ztna.member | tee /tmp/allow-any-member.log | tail -25

# restore
python3 - <<'PY'
import os, sys
from pathlib import Path
sys.path.insert(0, "scripts/appliance/lib")
from secret_write import write_secret_file
t = (Path(os.environ["POMERIUM_BACKUP_DIR"]) / "config.yaml").read_text(encoding="utf-8")
write_secret_file(Path("data/pomerium/config.yaml"), t)
print("restored backup")
PY
rm -rf "$POMERIUM_BACKUP_DIR"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate pomerium
echo "probe-ztna-allow-any-auth: done"
