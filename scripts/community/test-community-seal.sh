#!/usr/bin/env bash
# In-repo unit for Community FB-A-007/008. Does not touch the live HA disk.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
chmod +x scripts/community/preflight-seal.sh scripts/community/seal-community-disk.sh scripts/community/first-boot.sh

workdir="$(mktemp -d)"
trap 'rm -rf "${workdir}"' EXIT

# --- secrets present → fail ---
mkdir -p "${workdir}/dirty/config/jwt" "${workdir}/dirty/monitoring/prometheus/secrets"
echo secret > "${workdir}/dirty/config/jwt/private.pem"
echo secret > "${workdir}/dirty/.env"
mkdir -p "${workdir}/dirty/.git"
if ROOT="${workdir}/dirty" ./scripts/community/preflight-seal.sh; then
  echo "FAIL: preflight should reject secrets" >&2
  exit 1
fi
echo "OK: preflight fails on secrets"

# --- clean tree → pass ---
mkdir -p "${workdir}/clean"
if ! ROOT="${workdir}/clean" ./scripts/community/preflight-seal.sh; then
  echo "FAIL: preflight should pass on empty tree" >&2
  exit 1
fi
echo "OK: preflight passes on empty tree"

# --- first-boot generates JWT + .env ---
mkdir -p "${workdir}/boot"
cp -a "${ROOT}/.env.example" "${workdir}/boot/.env.example" 2>/dev/null || true
ROOT="${workdir}/boot" SWG_OPERATOR_USER="nobody-does-not-exist" ./scripts/community/first-boot.sh
test -s "${workdir}/boot/config/jwt/private.pem"
test -s "${workdir}/boot/config/jwt/public.pem"
grep -q '^FAIL_OPEN=false' "${workdir}/boot/.env"
echo "OK: first-boot generated JWT and FAIL_OPEN=false"

# --- dry-run seal refuses virt-sysprep ---
out="$(ROOT="${workdir}/clean" ./scripts/community/seal-community-disk.sh)"
echo "${out}" | grep -q 'dry-run only'
echo "OK: seal dry-run refuses virt-sysprep"

# --- live lab disk name refused ---
if ./scripts/community/seal-community-disk.sh --really-sysprep /tmp/swgProject-lab.qcow2 2>/dev/null; then
  echo "FAIL: should refuse lab-looking disk name" >&2
  exit 1
fi
echo "PASS: community seal unit"
