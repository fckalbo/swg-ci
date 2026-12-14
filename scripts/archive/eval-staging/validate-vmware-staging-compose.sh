#!/usr/bin/env bash
# Validate VMware staging compose merge (structural — no live stack required).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT"

COMPOSE=(docker compose -p swg-project-staging)
FILES=(-f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml -f compose/archive/docker-compose.ai.yml -f compose/archive/docker-compose.vmware-staging.yml)
PROFILES=(--profile appliance --profile ha-redundant --profile edge-ai)

section() { printf '\n==> %s\n' "$1"; }

section "Staging compose config merge"
"${COMPOSE[@]}" "${FILES[@]}" "${PROFILES[@]}" config --quiet

section "Required staging artifacts"
test -f docs/archive/staging-playbooks/staging/VMWARE_STAGING_PLAYBOOK.md
test -f config/staging/sizing-manifest.yaml
test -f config/vmware/vmware-staging.vmx.snippet
test -f config/netplan/staging-dual-nic.yaml.example
test -f compose/archive/docker-compose.vmware-staging.yml
test -f scripts/archive/eval-staging/deploy-vmware-staging.sh

section "Sizing manifest parse"
PY="${ROOT}/.venv/bin/python"
if [[ ! -x "$PY" ]]; then PY=python3; fi
"$PY" - <<'PY'
import yaml
from pathlib import Path
data = yaml.safe_load(Path("config/staging/sizing-manifest.yaml").read_text())
assert data["orchestrator"] == "docker-compose-profiles"
assert data["vmware_guest"].get("ram_gib_recommended", data["vmware_guest"].get("ram_gib", 0)) >= 16
assert "ai_swg_run" in data["ipc_tmpfs"]["compose_volume"]
print("sizing-manifest.yaml OK")
PY

section "GPU reservation without privileged"
grep -q 'capabilities: \[gpu\]' compose/archive/docker-compose.ai.yml
grep -q 'capabilities: \[gpu\]' compose/archive/docker-compose.vmware-staging.yml
if grep -q 'privileged: true' compose/archive/docker-compose.ai.yml compose/archive/docker-compose.vmware-staging.yml 2>/dev/null; then
  echo "ERROR: staging/AI compose must not use privileged: true" >&2
  exit 1
fi

section "OOM asymmetric caps (AI classifier sacrificed first)"
grep -q 'oom_score_adj: 500' compose/archive/docker-compose.vmware-staging.yml
grep -q 'oom_score_adj: -500' compose/archive/docker-compose.vmware-staging.yml

section "Orchestration comparison manifest"
test -f config/staging/orchestration-comparison.yaml
"$PY" - <<'PY'
import yaml
from pathlib import Path
data = yaml.safe_load(Path("config/staging/orchestration-comparison.yaml").read_text())
lat = next(c for c in data["criteria"] if c["id"] == "inline_packet_latency")
assert "docker_compose" in lat and "kubernetes" in lat
print("orchestration-comparison.yaml OK")
PY

section "Provision script artifacts"
test -x scripts/archive/eval-staging/provision-appliance-host.sh
grep -q 'ip_forward=1' scripts/archive/eval-staging/provision-appliance-host.sh
grep -q 'ai-swg-agent' scripts/archive/eval-staging/provision-appliance-host.sh
grep -q '/run/ai-swg' scripts/archive/eval-staging/provision-appliance-host.sh
grep -q 'nvidia-ctk runtime configure' scripts/archive/eval-staging/provision-appliance-host.sh

section "Tmpfs IPC volume"
grep -q 'type: tmpfs' compose/archive/docker-compose.vmware-staging.yml
grep -q '/run/ai-swg' compose/archive/docker-compose.vmware-staging.yml

section "HAProxy wildcard bind (data plane)"
grep -q 'bind \*:80' config/haproxy.cfg
grep -q 'bind \*:443' config/haproxy.cfg

section "VMware staging compose validation PASSED"
