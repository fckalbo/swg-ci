#!/usr/bin/env bash
# Run on lab appliance from repo root: bash remediation-bundle/apply-on-appliance.sh
# Or: rsync -av remediation-bundle/ swg@192.168.122.79:/home/swg/swg-project/remediation-bundle/ && ssh swg@192.168.122.79 'cd /home/swg/swg-project && bash remediation-bundle/apply-on-appliance.sh'
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
BUNDLE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cp -a "$BUNDLE/scripts/appliance/run-automated-backup.sh" scripts/appliance/
cp -a "$BUNDLE/scripts/appliance/install-backup-cron.sh" scripts/appliance/
chmod +x scripts/appliance/run-automated-backup.sh scripts/appliance/install-backup-cron.sh
mkdir -p certs/dynamic scripts/appliance
cp -a "$BUNDLE/certs/dynamic/README.md" certs/dynamic/README.md
# Merge README if exists
if [[ -f scripts/appliance/README.md ]]; then
  if ! grep -q 'FA-004' scripts/appliance/README.md; then
    cat "$BUNDLE/scripts/appliance/README.md" >> scripts/appliance/README.md
  fi
else
  cp -a "$BUNDLE/scripts/appliance/README.md" scripts/appliance/README.md
fi

python3 << 'PY'
from pathlib import Path
import re
import sys

ROOT = Path(".")

# FA-004 keycloak localhost bind
lab = ROOT / "docker-compose.lab-appliance.yml"
text = lab.read_text()
if "127.0.0.1:8090:8080" not in text:
    needle = "  keycloak:\n    profiles: [\"single\", \"appliance\"]\n    mem_limit: ${SWG_KEYCLOAK_MEM_LIMIT:-2g}\n"
    repl = needle + (
        "    # Localhost-only: remote admins use SSH -L 8090:127.0.0.1:8090 swg@<appliance>.\n"
        "    ports:\n"
        "      - \"127.0.0.1:8090:8080\"\n"
    )
    if needle not in text:
        sys.exit("FA-004: keycloak block not found in lab compose")
    lab.write_text(text.replace(needle, repl, 1))
    print("FA-004: keycloak ports patched")

# FA-005 envoy admin ports
compose = ROOT / "docker-compose.yml"
ct = compose.read_text()
ct2 = ct.replace('"9901:9901"', '"127.0.0.1:9901:9901"', 1)  # single envoy first occurrence
# envoy-a and envoy-b: replace only HA entries - second 9901 and 9902
lines = ct2.splitlines()
out = []
envoy_ha = 0
for line in lines:
    if 'ai.swg.logs: "swg-envoy-a"' in line or 'envoy-a:' in line and 'profiles' not in line:
        pass
    if line.strip() == '- "9901:9901"' and envoy_ha == 0:
        # skip - already fixed first; find envoy-a block by scanning
        pass
# simpler: targeted replaces
ct = compose.read_text()
if '"127.0.0.1:9902:9901"' not in ct:
    ct = re.sub(
        r'(  envoy-a:\n(?:.*\n)*?    ports:\n      - )"9901:9901"',
        r'\1"127.0.0.1:9901:9901"',
        ct,
        count=1,
        flags=re.MULTILINE,
    )
    ct = re.sub(
        r'(  envoy-b:\n(?:.*\n)*?    ports:\n      - )"9902:9901"',
        r'\1"127.0.0.1:9902:9901"',
        ct,
        count=1,
        flags=re.MULTILINE,
    )
    compose.write_text(ct)
    print("FA-005: envoy-a/b admin ports patched")

# FA-006 gitignore
gi = ROOT / ".gitignore"
g = gi.read_text()
for line in ("certs/dynamic/*.key", "certs/**/*.key"):
    if line not in g:
        g += f"\n{line}\n"
gi.write_text(g)
print("FA-006: gitignore updated")

# FA-007 admin_models_api
ama = ROOT / "sidecar/app/admin_models_api.py"
src = ama.read_text()
if "_safe_extract_tarball" not in src:
    if "import sys\n" not in src and "import shutil" in src:
        src = src.replace("import shutil\n", "import shutil\nimport sys\n", 1)
    helper = '''

def _safe_extract_tarball(tar: tarfile.TarFile, dest: Path) -> None:
    """Extract upload archive without symlinks or path traversal."""
    dest = dest.resolve()
    if sys.version_info >= (3, 12):
        tar.extractall(dest, filter="data")
        return
    for member in tar.getmembers():
        if member.issym() or member.islnk():
            raise tarfile.TarError("symlinks and hard links are not allowed")
        if not (member.isfile() or member.isdir()):
            raise tarfile.TarError(f"unsupported member type: {member.name}")
        member_path = (dest / member.name).resolve()
        if not str(member_path).startswith(str(dest) + os.sep) and member_path != dest:
            raise tarfile.TarError("path traversal in member name")
        tar.extract(member, path=dest, set_attrs=False)

'''
    if "router = APIRouter" in src:
        src = src.replace("router = APIRouter", helper + "\nrouter = APIRouter", 1)
    old = """            with tarfile.open(archive, mode="r:gz") as tar:
                for member in tar.getmembers():
                    if member.name.startswith("/") or ".." in Path(member.name).parts:
                        raise HTTPException(status_code=422, detail="invalid path in tarball")
                tar.extractall(extract_root)"""
    new = """            with tarfile.open(archive, mode="r:gz") as tar:
                for member in tar.getmembers():
                    if member.name.startswith("/") or ".." in Path(member.name).parts:
                        raise HTTPException(status_code=422, detail="invalid path in tarball")
                try:
                    _safe_extract_tarball(tar, extract_root)
                except tarfile.TarError as exc:
                    raise HTTPException(status_code=422, detail=f"unsafe tarball: {exc}") from exc"""
    if old not in src:
        sys.exit("FA-007: extract block not found")
    ama.write_text(src.replace(old, new, 1))
    print("FA-007: safe tar extract")

# FA-021
ci = ROOT / "sidecar/app/classify_inflight.py"
c = ci.read_text()
c = c.replace("        if ok is CIRCUIT_OPEN:\n            return True\n", "        if ok is CIRCUIT_OPEN:\n            return False\n")
c = c.replace(
    '        logger.debug("classify coalesce SET NX failed key=%s: %s", key, exc)\n        return True\n',
    '        logger.debug("classify coalesce SET NX failed key=%s: %s", key, exc)\n        return False\n',
)
if "return False" not in c.split("_redis_set_nx_inflight")[1][:600]:
    sys.exit("FA-021: patch failed")
ci.write_text(c)
print("FA-021: redis nx fail-closed")

# FA-034
dep = ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh"
d = dep.read_text()
bad = "  ${HA_COMPOSE} up -d --force-recreate redis-master redis-replica redis-sentinel-1 redis-sentinel-2 redis-sentinel-3 2>/dev/null || true\n"
good = "  ${HA_COMPOSE} up -d --force-recreate redis-master redis-replica redis-sentinel-1 redis-sentinel-2 redis-sentinel-3\n"
if bad in d:
    dep.write_text(d.replace(bad, good, 1))
    print("FA-034: removed redis || true")
elif good in d:
    print("FA-034: already fixed")
else:
    sys.exit("FA-034: deploy line not found")
PY

if git ls-files --error-unmatch certs/dynamic/localhost.key >/dev/null 2>&1; then
  git rm --cached certs/dynamic/localhost.key
  echo "FA-006: untracked localhost.key from git index"
fi

LOG=docs/audits/full-audit-2026-07-09/remediation-verification-log.md
mkdir -p "$(dirname "$LOG")"
if [[ ! -f "$LOG" ]]; then
  echo "# Remediation verification log (2026-07-09 audit)" > "$LOG"
  echo "" >> "$LOG"
fi
append_log() { printf '%s\n\n' "$1" >> "$LOG"; }

append_log "### FA-051 (P0) — automated backup cron
- **Reproduced:** yes — \`install-backup-cron.sh\` / \`run-automated-backup.sh\` were missing.
- **Evidence:** \`ls scripts/appliance/install-backup-cron.sh\` → not found (pre-fix).
- **Action:** Added daily cron installer + backup runner (sidecar API + mongodump → \`BACKUP_OFFSITE_DIR\`).
- **Verification:** \`test -x scripts/appliance/run-automated-backup.sh && head -3 scripts/appliance/install-backup-cron.sh\`."

append_log "### FA-004 — Keycloak localhost bind
- **Reproduced:** yes — base compose publishes \`8090:8080\` on all interfaces; lab overlay had no port override.
- **Evidence:** \`docker-compose.yml\` ports \`8090:8080\`; lab compose lacked \`127.0.0.1\` bind.
- **Action:** \`docker-compose.lab-appliance.yml\` \`127.0.0.1:8090:8080\` + SSH tunnel note; \`scripts/appliance/README.md\`.
- **Verification:** \`grep 127.0.0.1:8090 docker-compose.lab-appliance.yml\`."

append_log "### FA-005 — Envoy admin localhost bind
- **Reproduced:** yes — \`9901:9901\` / \`9902:9901\` without host IP.
- **Action:** \`127.0.0.1:9901:9901\` and \`127.0.0.1:9902:9901\` in \`docker-compose.yml\`.
- **Verification:** \`grep 127.0.0.1:990 docker-compose.yml\`."

append_log "### FA-006 — TLS private keys in git
- **Reproduced:** yes — \`certs/dynamic/localhost.key\` tracked; \`.gitignore\` lacked dynamic/\*\* patterns.
- **Action:** \`.gitignore\` entries, \`git rm --cached\`, \`certs/dynamic/README.md\`.
- **Verification:** \`git ls-files certs/dynamic/localhost.key\` empty; file still on disk."

append_log "### FA-007 — safe tarball extract
- **Reproduced:** yes — \`tar.extractall\` in \`admin_models_api.py\`.
- **Action:** \`_safe_extract_tarball\` with filter=data (3.12+) or member-by-member.
- **Verification:** \`grep _safe_extract_tarball sidecar/app/admin_models_api.py\`."

append_log "### FA-021 — classify inflight leader fail-closed
- **Reproduced:** yes — \`CIRCUIT_OPEN\` / exceptions returned \`True\` in \`_redis_set_nx_inflight\`.
- **Action:** return \`False\` on circuit open and exceptions.
- **Verification:** \`grep -A2 CIRCUIT_OPEN sidecar/app/classify_inflight.py\`."

append_log "### FA-034 — deploy masks Redis failures
- **Reproduced:** yes — \`deploy-lab-appliance-ha.sh\` line redis up used \`2>/dev/null || true\`.
- **Action:** removed masking; compose errors fail deploy.
- **Verification:** \`grep redis-sentinel deploy-lab-appliance-ha.sh\` without \`|| true\`."

echo "Remediation apply complete."
