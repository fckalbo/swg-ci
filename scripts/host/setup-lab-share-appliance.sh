#!/usr/bin/env bash
# Samba lab share on swgProject (192.168.122.78) — no hypervisor sudo required.
# Exposes ~/swg-lab-share as \\192.168.122.78\swg-lab
#
#   ./scripts/host/setup-lab-share-appliance.sh
#   ./scripts/host/mount-lab-share-all.sh
set -euo pipefail

SHARE_HOST="${SWG_LAB_SHARE_HOST:-192.168.122.78}"
APPLIANCE="${SWG_LAB_APPLIANCE:-swg@${SHARE_HOST}}"
SHARE_NAME="${SWG_LAB_SHARE_NAME:-swg-lab}"
SMB_USER="${SWG_LAB_SHARE_USER:-swg}"
SMB_PASS="${SWG_LAB_SHARE_PASS:-swg}"
CONTAINER="${SWG_LAB_SAMBA_CONTAINER:-swg-lab-share}"
BIND="${SWG_LAB_SHARE_BIND:-127.0.0.1}"

# F-133: SMB password via scp'd 0600 file (never in the ssh command string).
_smb_dir="$(mktemp -d "${TMPDIR:-/tmp}/amastan-smb.XXXXXX")"
chmod 700 "${_smb_dir}"
printf '%s\n' "${SMB_PASS}" >"${_smb_dir}/pass"
chmod 600 "${_smb_dir}/pass"
_remote_pass="/tmp/amastan-smb-pass.$$"
scp -o BatchMode=yes "${_smb_dir}/pass" "${APPLIANCE}:${_remote_pass}"
rm -rf "${_smb_dir}"
ssh -o BatchMode=yes "${APPLIANCE}" \
  "SHARE_NAME='${SHARE_NAME}' SMB_USER='${SMB_USER}' CONTAINER='${CONTAINER}' BIND='${BIND}' PASSFILE='${_remote_pass}' bash -s" <<'REMOTE'
set -euo pipefail
SMB_PASS="$(cat "${PASSFILE}")"
rm -f "${PASSFILE}"
DIR="${HOME}/swg-lab-share"
mkdir -p "${DIR}"
if [[ ! -f "${DIR}/README.txt" ]]; then
  cat >"${DIR}/README.txt" <<EOF
SWG KVM lab shared folder
=========================
UNC (Windows): \\\\192.168.122.78\\swg-lab
Linux mount:   //192.168.122.78/swg-lab -> /mnt/swg-lab

User: ${SMB_USER}
Pass: (see docsV2/LAB_NETWORK.md)

Drop installers, scripts, and lab artifacts here — visible on DC01, WinVM01/02, and swgProject.
EOF
fi

docker rm -f "${CONTAINER}" 2>/dev/null || true
docker run -d \
  --name "${CONTAINER}" \
  --restart unless-stopped \
  -p ${BIND}:139:139 \
  -p ${BIND}:445:445 \
  -v "${DIR}:/share" \
  dperson/samba \
  -u "${SMB_USER};${SMB_PASS}" \
  -s "${SHARE_NAME};/share;yes;no;yes;all;none;all;all;${SMB_USER}"

sleep 3
docker ps --filter "name=${CONTAINER}" --format '{{.Names}} {{.Status}}'
echo "OK: \\\\192.168.122.78\\${SHARE_NAME} -> ${DIR}"
REMOTE

echo ""
echo "Lab share running on appliance."
echo "  UNC:  \\\\${SHARE_HOST}\\${SHARE_NAME}"
echo "  User: ${SMB_USER}"
echo "  Pass: (SWG_LAB_SHARE_PASS / see docsV2/LAB_NETWORK.md)"
echo ""
echo "Next: SWG_LAB_SHARE_HOST=${SHARE_HOST} ./scripts/host/mount-lab-share-all.sh"
