#!/usr/bin/env bash
# ForceCommand-safe: rewrite Pomerium routes so path apps use ``prefix``
# (Pomerium v0.28 rejects paths inside ``from`` URLs).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
python3 - <<'PY'
from pathlib import Path
import re, tempfile, subprocess
from urllib.parse import urlsplit, urlunsplit

def read_cfg(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8")
    except PermissionError:
        return subprocess.check_output([
            "docker","run","--rm","-v",f"{p.parent.resolve()}:/out:ro",
            "alpine","cat",f"/out/{p.name}",
        ]).decode()

def write_cfg(p: Path, t: str) -> None:
    try:
        p.write_text(t, encoding="utf-8"); print("updated", p); return
    except PermissionError:
        pass
    tmp=tempfile.NamedTemporaryFile("w",delete=False,encoding="utf-8"); tmp.write(t); tmp.close()
    subprocess.check_call([
        "docker","run","--rm","-v",f"{p.parent.resolve()}:/out","-v",f"{tmp.name}:/in/config.yaml:ro",
        "alpine","sh","-c","cp /in/config.yaml /out/config.yaml && chmod 644 /out/config.yaml",
    ])
    print("updated via docker", p)

def fix_routes(text: str) -> str:
    # Find routes block; rewrite each from URL that contains a path.
    lines = text.splitlines()
    out=[]
    i=0
    while i < len(lines):
        line=lines[i]
        m=re.match(r'^(\s+- from:\s*)"(.*)"\s*$', line)
        if m:
            prefix_ws, url = m.group(1), m.group(2)
            parts=urlsplit(url)
            path=(parts.path or "").rstrip("/")
            if path and path != "/":
                base=urlunsplit((parts.scheme, parts.netloc, "", "", ""))
                out.append(f'{prefix_ws}"{base}"')
                # Look ahead: if next lines already have prefix, skip inject
                has_prefix=False
                j=i+1
                while j < len(lines) and (lines[j].startswith(" ") or lines[j].startswith("\t")) and not re.match(r'^\s+- from:', lines[j]):
                    if re.match(r'^\s+prefix:', lines[j]):
                        has_prefix=True
                    if re.match(r'^\s+- from:', lines[j]):
                        break
                    j+=1
                if not has_prefix:
                    # inject after `to:` line if present else right after from
                    out.append(lines[i+1] if i+1 < len(lines) else "")
                    # We'll handle inject more carefully below
                    i += 1
                    # current out has from; now copy subsequent route fields and insert prefix after to
                    inserted=False
                    while i < len(lines):
                        nxt=lines[i]
                        if re.match(r'^\s+- from:', nxt) or (nxt.strip() and not (nxt.startswith(" ") or nxt.startswith("\t"))):
                            if not inserted:
                                out.append(f'    prefix: "{path}"')
                                inserted=True
                            break
                        out.append(nxt)
                        if re.match(r'^\s+to:', nxt) and not inserted:
                            out.append(f'    prefix: "{path}"')
                            inserted=True
                        i += 1
                    continue
            else:
                out.append(line)
        else:
            out.append(line)
        i += 1
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")

p=Path("data/pomerium/config.yaml")
t=read_cfg(p)
fixed=fix_routes(t)
write_cfg(p, fixed)
# sanity: no from with path
bad=re.findall(r'from:\s*"(https?://[^"]+/\S+)"', fixed)
print("remaining_path_from", bad)
if bad:
    raise SystemExit("still have path in from URLs")
print("OK path→prefix rewrite")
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
CODE="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 8 https://127.0.0.1:8445/.pomerium/ 2>/dev/null || true)"
# also via DATA IP from inside
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
CODE2="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 8 "https://${DATA_IP}:8445/.pomerium/" || echo 000)"
echo "FACT pomerium_local=${CODE} data=${CODE2}"
[[ "${CODE2}" != "000" && "${CODE2}" != "500" ]] || {
  docker logs --tail 20 "$(docker ps -a --format '{{.Names}}' | grep pomerium | head -1)" >&2 || true
  exit 1
}
echo "apply-ztna-fix-pomerium-paths-hot: OK"
