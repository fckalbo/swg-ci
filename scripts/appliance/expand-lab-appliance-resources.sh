#!/usr/bin/env bash
# Expand appliance VM disk + apply raised container RAM limits, then redeploy stack.
#
# On libvirt host (disk + VM RAM):
#   sudo ./scripts/appliance/expand-lab-appliance-resources.sh
#
# On appliance only (container limits + compose recreate):
#   ./scripts/appliance/expand-lab-appliance-resources.sh --skip-vm
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SKIP_VM=0
DISK_ADD_GIB="${SWG_DISK_ADD_GIB:-50}"
APPLIANCE_VM="${APPLIANCE_VM:-swgProject}"
APPLIANCE_DISK="${APPLIANCE_DISK:-/home/odinzero/Documents/swgProject/swgProject-restored-test.qcow2}"
LAB="${LAB:-swg@192.168.122.78}"

[[ "${1:-}" == "--skip-vm" ]] && SKIP_VM=1

apply_env_on_appliance() {
  ssh "${LAB}" bash -s <<'REMOTE'
set -euo pipefail
cd ~/swg-project
touch .env
if grep -q 'Lab appliance resource limits' .env 2>/dev/null; then
  sed -i '/# Lab appliance resource limits/,/^SWG_PROMETHEUS_MEM_LIMIT=/d' .env
fi
cat >> .env <<'EOF'

# Lab appliance resource limits (load-test / 52 GiB VM)
SWG_HAPROXY_MEM_LIMIT=768m
SWG_ENVOY_MEM_LIMIT=4g
SWG_SIDECAR_MEM_LIMIT=6g
SWG_SIDECAR_TEST_MEM_LIMIT=4g
SWG_ENVOY_TEST_MEM_LIMIT=1g
SWG_REDIS_MEM_LIMIT=2560m
SWG_MONGO_MEM_LIMIT=5g
SWG_ETCD_MEM_LIMIT=2g
SWG_MINIO_MEM_LIMIT=1g
SWG_TRITON_MEM_LIMIT=5g
SWG_MILVUS_MEM_LIMIT=4g
LOKI_MEM_LIMIT=2560m
SWG_PROMTAIL_MEM_LIMIT=768m
SWG_KEYCLOAK_MEM_LIMIT=2g
SWG_OPENLDAP_MEM_LIMIT=768m
SWG_GOBLIN_MEM_LIMIT=2g
SWG_TEMPO_MEM_LIMIT=1g
SWG_OTEL_MEM_LIMIT=768m
SWG_CADVISOR_MEM_LIMIT=768m
SWG_ALERTMANAGER_MEM_LIMIT=384m
SWG_CERT_ROTATOR_MEM_LIMIT=512m
SWG_GRAFANA_MEM_LIMIT=1536m
SWG_PROMETHEUS_MEM_LIMIT=2g
EOF
REMOTE
}

if [[ "$SKIP_VM" == "0" ]]; then
  echo "==> Resize appliance VM RAM/vCPU"
  bash "${ROOT}/scripts/appliance/resize-kvm-lab-vms.sh"

  if [[ -f "$APPLIANCE_DISK" ]]; then
    echo "==> Grow disk image +${DISK_ADD_GIB}G: ${APPLIANCE_DISK}"
    qemu-img resize "${APPLIANCE_DISK}" +"${DISK_ADD_GIB}G"
  else
    echo "WARN: disk image not found at ${APPLIANCE_DISK} — skip qemu-img resize"
  fi

  echo "==> Grow root filesystem inside appliance"
  ssh "${LAB}" 'sudo growpart /dev/sda 3 2>/dev/null || sudo growpart /dev/vda 3 2>/dev/null || true
    sudo pvresize /dev/sda3 2>/dev/null || sudo pvresize /dev/vda3 2>/dev/null || true
    sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv 2>/dev/null || sudo lvextend -l +100%FREE /dev/mapper/ubuntu--vg-ubuntu--lv 2>/dev/null || true
    sudo resize2fs /dev/ubuntu-vg/ubuntu-lv 2>/dev/null || sudo resize2fs /dev/mapper/ubuntu--vg-ubuntu--lv 2>/dev/null || true
    df -h /'
fi

echo "==> Sync compose overlay + .env"
rsync -az "${ROOT}/docker-compose.lab-appliance.yml" "${LAB}:~/swg-project/"
apply_env_on_appliance

echo "==> Recreate stack with new limits"
ssh "${LAB}" 'cd ~/swg-project && ./scripts/appliance/deploy-lab-appliance-ha.sh && ./scripts/appliance/lab-test-stack.sh up 2>/dev/null || true'

echo ""
echo "expand-lab-appliance-resources: done"
ssh "${LAB}" 'free -h; df -h /; docker stats --no-stream --format "{{.Name}}\t{{.MemUsage}}" | grep swg-project | head -12'
