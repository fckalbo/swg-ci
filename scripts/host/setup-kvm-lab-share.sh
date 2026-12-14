#!/usr/bin/env bash
# Host-side Samba share for the KVM lab (192.168.122.0/24).
# Exposes /var/lib/swg-lab/share as \\192.168.122.1\swg-lab
#
#   sudo ./scripts/host/setup-kvm-lab-share.sh
#   ./scripts/host/mount-lab-share-all.sh          # mount/map on all lab VMs
set -euo pipefail

SHARE_ROOT="${SWG_LAB_SHARE_ROOT:-/var/lib/swg-lab/share}"
SHARE_NAME="${SWG_LAB_SHARE_NAME:-swg-lab}"
SMB_USER="${SWG_LAB_SHARE_USER:-swg}"
SMB_PASS="${SWG_LAB_SHARE_PASS:-swg}"
CONF_DROP="/etc/samba/smb.d/swg-lab.conf"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

echo "==> Installing Samba (if needed)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq samba samba-common-bin >/dev/null

echo "==> Creating share directory: ${SHARE_ROOT}"
install -d -m 0775 "${SHARE_ROOT}"
install -d -m 0755 /var/lib/swg-lab
# Writable by share user; lab VMs connect as swg via Samba.
chown "${SMB_USER}:sambashare" "${SHARE_ROOT}" 2>/dev/null || chown root:sambashare "${SHARE_ROOT}" || true
chmod 0775 "${SHARE_ROOT}"

if ! id "${SMB_USER}" &>/dev/null; then
  useradd -M -s /usr/sbin/nologin "${SMB_USER}"
fi
usermod -aG sambashare "${SMB_USER}" 2>/dev/null || true

if ! pdbedit -L 2>/dev/null | grep -q "^${SMB_USER}:"; then
  printf '%s\n%s\n' "${SMB_PASS}" "${SMB_PASS}" | smbpasswd -a -s "${SMB_USER}"
else
  printf '%s\n%s\n' "${SMB_PASS}" "${SMB_PASS}" | smbpasswd -s "${SMB_USER}"
fi
smbpasswd -e "${SMB_USER}" >/dev/null

mkdir -p /etc/samba/smb.d
cat >"${CONF_DROP}" <<EOF
# SWG KVM lab shared folder — managed by scripts/host/setup-kvm-lab-share.sh
[global]
   workgroup = SWG
   server min protocol = SMB2
   map to guest = Bad User
   hosts allow = 127.0.0.1 192.168.122.0/24

[${SHARE_NAME}]
   path = ${SHARE_ROOT}
   browseable = yes
   read only = no
   guest ok = no
   valid users = ${SMB_USER}
   force user = ${SMB_USER}
   create mask = 0664
   directory mask = 0775
EOF

if ! grep -q 'include = /etc/samba/smb.d/\*.conf' /etc/samba/smb.conf 2>/dev/null; then
  printf '\ninclude = /etc/samba/smb.d/*.conf\n' >>/etc/samba/smb.conf
fi

# Seed a welcome file (idempotent).
README="${SHARE_ROOT}/README.txt"
if [[ ! -f "${README}" ]]; then
  cat >"${README}" <<EOF
SWG KVM lab shared folder
=========================
UNC (Windows): \\\\192.168.122.1\\${SHARE_NAME}
Linux mount:   //192.168.122.1/${SHARE_NAME} -> /mnt/swg-lab

User: ${SMB_USER}
Pass: (see docsV2/LAB_NETWORK.md)

Drop installers, scripts, and lab artifacts here — visible on DC01, WinVM01/02, and swgProject.
EOF
  chown "${SMB_USER}:sambashare" "${README}" 2>/dev/null || true
fi

echo "==> Enabling smbd/nmbd"
systemctl enable smbd nmbd >/dev/null
systemctl restart smbd nmbd
testparm -s >/dev/null

# Host mount point for convenience (same share, loopback).
HOST_MNT="/mnt/swg-lab"
install -d -m 0755 "${HOST_MNT}"
CREDS="/etc/swg-lab-share.credentials"
if [[ ! -f "${CREDS}" ]]; then
  cat >"${CREDS}" <<EOF
username=${SMB_USER}
password=${SMB_PASS}
domain=WORKGROUP
EOF
  chmod 0600 "${CREDS}"
fi
if ! mountpoint -q "${HOST_MNT}"; then
  mount -t cifs "//127.0.0.1/${SHARE_NAME}" "${HOST_MNT}" \
    -o "credentials=${CREDS},uid=$(id -u odinzero 2>/dev/null || echo 0),gid=$(id -g odinzero 2>/dev/null || echo 0),file_mode=0664,dir_mode=0775,noperm" \
    || echo "WARN: host loopback mount skipped (share still works over virbr0)"
fi

echo ""
echo "OK: lab share ready"
echo "  Path:   ${SHARE_ROOT}"
echo "  UNC:    \\\\192.168.122.1\\${SHARE_NAME}"
echo "  User:   ${SMB_USER}"
echo "  Pass:   (SWG_LAB_SHARE_PASS / see docsV2/LAB_NETWORK.md)"
echo ""
echo "Next: ./scripts/host/mount-lab-share-all.sh"
