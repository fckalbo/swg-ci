#!/usr/bin/env bash
# F-layer host branding + G1 bootstrap staging + image policy + breakglass SSH posture.
set -euo pipefail

# shellcheck disable=SC2034  # read by lib-provision.sh after source
AMASTAN_PROVISION_SCRIPT=01-install-amastan-host.sh
# shellcheck source=/var/lib/amastan-build/lib-provision.sh
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

POLICY=/etc/amastan/image-policy
TOKEN_DEST=/etc/amastan/swg-license.key
BG_PUB_DEST=/etc/amastan/breakglass/vendor_breakglass_ed25519.pub
DEV_FLAG=${AMASTAN_IMAGE_DEV:-false}
SSH_POLICY=${AMASTAN_SSH_POLICY:-breakglass}
TOKEN_FILE=${IMAGE_COMMUNITY_TOKEN_FILE:-}
BG_PUB_FILE=${IMAGE_BREAKGLASS_PUBKEY_FILE:-}
BOOTSTRAP_SRC=/etc/cryptsetup-initramfs/cryptroot.key
REPO_OPT=/opt/amastan
FILES_DIR=/opt/amastan/packaging/image/files

die() { echo "01-install-amastan-host: $*" >&2; exit 1; }

[[ -r $BOOTSTRAP_SRC ]] || BOOTSTRAP_SRC=/etc/amastan/bootstrap-luks.key
[[ -r $BOOTSTRAP_SRC ]] || die "factory bootstrap key missing (autoinstall cryptroot.key)"

amastan_apt_get update -qq
# ufw stays installed and disabled (CTO ruling Q6): the host firewall is our own
# iptables chains (amastan-host-firewall.service below), the backend Goblin uses too.
amastan_apt_get install -y -qq \
  cryptsetup clevis clevis-luks clevis-tpm2 clevis-initramfs tpm2-tools \
  plymouth plymouth-theme-spinner chrony ufw openssh-server cloud-guest-utils iptables

# The Goblin session firewall is applied on the host by
# /opt/goblin/deploy/appliance/goblin-appliance-firewall.sh, which runs
# `python -m control.firewall`. That needs Goblin's Python packages; the base OS
# has none of them and the appliance is offline after install, so build the
# environment now from the same hash-pinned list the control image uses.
GOBLIN_VENV=/opt/goblin/.venv
GOBLIN_REQ=$REPO_OPT/third_party/goblin/deploy/appliance/requirements.txt
if [[ -f $GOBLIN_REQ ]]; then
  amastan_apt_get install -y -qq python3-venv
  install -d -m 0755 /opt/goblin
  python3 -m venv "$GOBLIN_VENV"
  GOBLIN_WHEELS=/var/lib/amastan-build/amastan-payload/goblin-wheels
  if [[ -d $GOBLIN_WHEELS ]]; then
    # Offline from wheels the build host downloaded; hashes still enforced.
    "$GOBLIN_VENV/bin/pip" install --no-cache-dir --disable-pip-version-check --no-index \
      --find-links "$GOBLIN_WHEELS" --require-hashes --no-deps -r "$GOBLIN_REQ"
  else
    "$GOBLIN_VENV/bin/pip" install --no-cache-dir --disable-pip-version-check --retries 10 --timeout 60 \
      --require-hashes --no-deps -r "$GOBLIN_REQ"
  fi
  "$GOBLIN_VENV/bin/python" -c 'import pydantic_settings, dotenv' \
    || die "Goblin host firewall environment is incomplete ($GOBLIN_VENV)"
  [[ -f $REPO_OPT/third_party/goblin/scripts/g0-session-firewall.sh ]] \
    || die "third_party/goblin/scripts/g0-session-firewall.sh not shipped (packaging/image/amastan-source-paths.txt)"
else
  die "missing $GOBLIN_REQ (Goblin not shipped in /opt/amastan)"
fi

# ai-lite weights (build --ai-weights): not in git, shipped in the payload with a
# SHA-256 manifest. Without them every request fails closed ("Classification service
# unavailable"), so a release build always has them (build-qcow2.sh enforces it).
AI_SRC=/var/lib/amastan-build/amastan-payload/ai-lite-weights
AI_DEST=$REPO_OPT/var/ai-lite-weights
if [[ -f $AI_SRC/SHA256SUMS ]]; then
  (cd "$AI_SRC" && sha256sum --quiet --strict -c SHA256SUMS) || die "ai-lite weights checksum mismatch in payload"
  install -d -m 0755 "$REPO_OPT/var" "$AI_DEST"
  cp -a "$AI_SRC/edge_ai" "$AI_SRC/heavy_ai" "$AI_DEST/"
  install -m 0644 "$AI_SRC/SHA256SUMS" "$AI_DEST/SHA256SUMS"
  chown -R root:root "$AI_DEST"
  chmod -R a+rX,go-w "$AI_DEST"
  echo "01-install-amastan-host: ai-lite weights installed ($(du -sh "$AI_DEST" | cut -f1))"
else
  echo "01-install-amastan-host: WARNING: no ai-lite weights in payload (development build)"
fi

install -d -m 0755 /etc/amastan /etc/amastan/breakglass
# W9-4 Q4: the Keycloak truststore folder (keycloak and keycloak-init bind it read-only).
install -d -m 0755 /var/lib/amastan/keycloak-truststore
install -d -m 0700 /run/amastan

printf 'required\n' > /etc/amastan/disk-encryption-required
chmod 0644 /etc/amastan/disk-encryption-required

install -m 0600 "$BOOTSTRAP_SRC" /etc/amastan/bootstrap-luks.key
if [[ ! -f /etc/cryptsetup-initramfs/cryptroot.key ]]; then
  install -m 0600 "$BOOTSTRAP_SRC" /etc/cryptsetup-initramfs/cryptroot.key
fi
need_initramfs=0
if [[ ! -f /etc/initramfs-tools/conf.d/amastan-bootstrap-key.conf ]]; then
  cat >/etc/initramfs-tools/conf.d/amastan-bootstrap-key.conf <<'EOF'
# Factory bootstrap key — removed after first-boot enrolment (G1).
export CRYPTSETUP_KEY_cryptroot="/etc/cryptsetup-initramfs/cryptroot.key"
EOF
  chmod 0644 /etc/initramfs-tools/conf.d/amastan-bootstrap-key.conf
  need_initramfs=1
fi
if [[ -f "$REPO_OPT/packaging/host/initramfs/clevis-premount" ]]; then
  if [[ ! -f /etc/initramfs-tools/hooks/clevis-premount ]]; then
    install -m 0755 "$REPO_OPT/packaging/host/initramfs/clevis-premount" \
      /etc/initramfs-tools/hooks/clevis-premount
    need_initramfs=1
  fi
fi
if [[ $need_initramfs -eq 1 ]]; then
  update-initramfs -u -k all
fi

cat >/etc/systemd/system/amastan-bootstrap-stage.service <<'UNIT'
[Unit]
Description=Stage factory LUKS bootstrap key for first-boot enrolment
DefaultDependencies=no
Before=amastan-luks-reencrypt-resume.service
ConditionPathExists=!/var/lib/amastan/disk-encryption.json
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash -c 'install -d -m 0700 /run/amastan; if [ ! -f /run/amastan/bootstrap.key ] && [ -f /etc/amastan/bootstrap-luks.key ]; then install -m 0600 /etc/amastan/bootstrap-luks.key /run/amastan/bootstrap.key; fi'
[Install]
WantedBy=multi-user.target
UNIT

# Boot-menu password design (W1-D): absent = design B (the build's random hash stays);
# "console" only when the build asked for design A (build-qcow2.sh --boot-menu-password-from-console).
rm -f /etc/amastan/boot-menu-password
if [[ -f /var/lib/amastan-build/amastan-payload/boot-menu-password ]]; then
  [[ $(tr -d '[:space:]' </var/lib/amastan-build/amastan-payload/boot-menu-password) == console ]] \
    || die "invalid boot-menu-password policy in payload"
  install -m 0644 /var/lib/amastan-build/amastan-payload/boot-menu-password /etc/amastan/boot-menu-password
fi

# Proof build (W1-D re-review NR-2): build-qcow2.sh --proof-build with a supplied, known
# boot-menu hash. Visible as a marker, in image-policy, on the console banner and in Setup.
rm -f /etc/amastan/proof-build
PROOF_BUILD=0
if [[ -s /var/lib/amastan-build/amastan-payload/proof-build ]]; then
  PROOF_BUILD=1
  install -m 0644 /var/lib/amastan-build/amastan-payload/proof-build /etc/amastan/proof-build
  printf '\nAMASTAN PROOF BUILD - known boot-menu password, test update key - not for customers\n\n' >> /etc/issue
fi

# Signed offline updates (W4-U) trust only this key (appliance-cli update.PinnedCosignPub), verified with
# the pinned cosign 00c-install-cosign.sh installed. build-qcow2.sh stages the founder's release public key
# (customer images, config/release/cosign.pub) or the QA test key (--proof-build --release-pub).
RELEASE_PUB_SRC=/var/lib/amastan-build/amastan-payload/release-cosign.pub
RELEASE_PUB_DEST=/etc/amastan/release/cosign.pub
rm -f "$RELEASE_PUB_DEST"
if [[ -s $RELEASE_PUB_SRC ]]; then
  if grep -q 'PRIVATE KEY' "$RELEASE_PUB_SRC"; then
    die "release key in the payload holds a PRIVATE key"
  fi
  grep -q -- '-----BEGIN PUBLIC KEY-----' "$RELEASE_PUB_SRC" || die "release key in the payload is not a PEM public key"
  [[ -x /usr/local/bin/cosign ]] || die "/usr/local/bin/cosign missing (00c-install-cosign.sh must run first)"
  install -d -m 0755 -o root -g root /etc/amastan/release
  install -m 0644 -o root -g root "$RELEASE_PUB_SRC" "$RELEASE_PUB_DEST"
  echo "01-install-amastan-host: release public key installed $(sha256sum <"$RELEASE_PUB_DEST" | cut -c1-16)"
elif [[ "${DEV_FLAG}" == "true" || "${DEV_FLAG}" == "1" ]]; then
  echo "01-install-amastan-host: WARNING: no release public key (development build): signed updates cannot verify"
else
  die "release public key missing from the payload (build-qcow2.sh: config/release/cosign.pub, or --proof-build --release-pub)"
fi

RUNTIME_ENV=/etc/amastan/runtime.env
{
  echo "SWG_LICENSE_KEYRING_DIR=/config/license/keyring"
  echo "SWG_LICENSE_KEY_FILE=/etc/amastan/swg-license.key"
} >"$RUNTIME_ENV"
chmod 0644 "$RUNTIME_ENV"

# Edition preset (plan D2, WP7): build-qcow2.sh --edition writes it into the
# payload. Setup reads /etc/amastan/edition, preselects the pack and skips its Pack
# screen. Lite ships no licence: it runs the built-in Lite feature set.
EDITION_SRC=/var/lib/amastan-build/amastan-payload/edition
EDITION=""
if [[ -f $EDITION_SRC ]]; then
  EDITION=$(tr -d '[:space:]' <"$EDITION_SRC")
  case "$EDITION" in
    lite|community) ;;
    *) die "invalid edition in payload: '$EDITION'" ;;
  esac
  printf '%s\n' "$EDITION" >/etc/amastan/edition
  chmod 0644 /etc/amastan/edition
fi

if [[ $EDITION == lite ]]; then
  [[ ! -s ${TOKEN_FILE:-/dev/null} ]] || die "Lite image must not carry a licence token"
  rm -f "$TOKEN_DEST"
elif [[ -n $TOKEN_FILE && -r $TOKEN_FILE && -s $TOKEN_FILE && $TOKEN_FILE != /dev/null ]]; then
  install -m 0640 "$TOKEN_FILE" "$TOKEN_DEST"
elif [[ "${DEV_FLAG}" == "true" || "${DEV_FLAG}" == "1" ]]; then
  cat >"$TOKEN_DEST" <<'EOF'
AMASTAN_DEV_COMMUNITY_TOKEN=1
pack=community-standard
watermark=DEVELOPMENT IMAGE — not for customers
EOF
  chmod 0640 "$TOKEN_DEST"
else
  die "licence token file required for release build"
fi

if [[ -n $BG_PUB_FILE && -r $BG_PUB_FILE && -s $BG_PUB_FILE && $BG_PUB_FILE != /dev/null ]]; then
  install -m 0644 "$BG_PUB_FILE" "$BG_PUB_DEST"
elif [[ "${DEV_FLAG}" == "true" || "${DEV_FLAG}" == "1" ]]; then
  cat >"$BG_PUB_DEST" <<'EOF'
# AMASTAN_DEV_BREAKGLASS_PUBKEY=1 — not for production
# Replace with vendor breakglass verify key after F-c1 ceremony.
EOF
  chmod 0644 "$BG_PUB_DEST"
else
  die "IMAGE_BREAKGLASS_PUBKEY_FILE required for release build"
fi

case "$SSH_POLICY" in
  none)
    systemctl disable ssh.service ssh.socket 2>/dev/null || true
    systemctl mask ssh.service ssh.socket 2>/dev/null || true
    ;;
  breakglass)
    # Vendor support account: no password, no home, and its login shell is the
    # fixed support menu (never bash). sshd also forces the menu (ForceCommand).
    if ! id amastan-support >/dev/null 2>&1; then
      useradd -r -M -d / -s /usr/local/bin/amastan-support-menu amastan-support
    fi
    usermod -d / -s /usr/local/bin/amastan-support-menu amastan-support
    passwd -l amastan-support 2>/dev/null || usermod -L amastan-support
    # The menu may run only `amastan-breakglass support ...` as root; that
    # command checks the window is open and records every action.
    install -d -m 0750 /etc/sudoers.d
    install -m 0440 "$FILES_DIR/sudoers.d-amastan-support" /etc/sudoers.d/amastan-support
    visudo -cf /etc/sudoers.d/amastan-support >/dev/null || die "sudoers.d/amastan-support does not parse"
    install -d -m 0755 /etc/ssh/sshd_config.d
    install -m 0644 "$FILES_DIR/sshd_config.d-amastan-breakglass.conf" \
      /etc/ssh/sshd_config.d/50-amastan-breakglass.conf
    systemctl disable ssh.service ssh.socket 2>/dev/null || true
    systemctl mask ssh.service ssh.socket 2>/dev/null || true
    install -m 0644 "$FILES_DIR/amastan-ssh-hostkeys.service" /etc/systemd/system/
    systemctl enable amastan-ssh-hostkeys.service
    # Break-glass windows close on time: the boot check closes a window that
    # ended while the box was off; install enables the timer with a not_after
    # drop-in (docs/ops/breakglass.md).
    for unit in amastan-breakglass-boot.service amastan-breakglass-expire.service amastan-breakglass-expire.timer; do
      install -m 0644 "$REPO_OPT/config/systemd/$unit" /etc/systemd/system/
    done
    systemctl enable amastan-breakglass-boot.service
    ;;
  *)
    die "unknown AMASTAN_SSH_POLICY: $SSH_POLICY"
    ;;
esac

{
  echo "ssh_policy=$SSH_POLICY"
  echo "image_dev=${DEV_FLAG}"
  echo "amastan_version=${AMASTAN_VERSION:-unknown}"
  echo "git_ref=${AMASTAN_GIT_REF:-unknown}"
  if [[ "${DEV_FLAG}" == "true" || "${DEV_FLAG}" == "1" ]]; then
    echo "banner=DEVELOPMENT IMAGE: not for customers"
  fi
  if [[ $PROOF_BUILD -eq 1 ]]; then
    echo "proof_build=yes"
    echo "banner=PROOF BUILD: known boot-menu password, not for customers"
  fi
} >"$POLICY"
chmod 0644 "$POLICY"

: > /etc/machine-id
chmod 0444 /etc/machine-id
rm -f /var/lib/dbus/machine-id
ln -sf /etc/machine-id /var/lib/dbus/machine-id

install -m 0755 "$FILES_DIR/amastan-stack-up" /usr/local/sbin/amastan-stack-up
install -d -m 0755 /usr/lib/amastan
install -m 0755 "$FILES_DIR/amastan-grow-root" /usr/local/sbin/amastan-grow-root
install -m 0755 "$FILES_DIR/amastan-grow-later" /usr/local/sbin/amastan-grow-later
install -m 0755 "$FILES_DIR/amastan-grow-later" /usr/lib/amastan/amastan-grow-later
install -m 0755 "$FILES_DIR/amastan-data-disk-enrol" /usr/local/sbin/amastan-data-disk-enrol
install -m 0755 "$FILES_DIR/amastan-data-disk-enrol" /usr/lib/amastan/amastan-data-disk-enrol
install -m 0755 "$FILES_DIR/amastan-data-disk-boot" /usr/local/sbin/amastan-data-disk-boot
# Drop-in templates copied by enrol/boot when a data disk is enrolled (ConditionPathIsMountPoint).
install -m 0644 "$FILES_DIR/amastan-stack.service.d-data-disk-mount.conf" \
  /usr/lib/amastan/amastan-stack.service.d-data-disk-mount.conf
install -m 0644 "$FILES_DIR/docker.service.d-data-disk-mount.conf" \
  /usr/lib/amastan/docker.service.d-data-disk-mount.conf
install -m 0644 "$FILES_DIR/amastan-grow-root.service" /etc/systemd/system/
install -m 0644 "$FILES_DIR/amastan-data-disk-boot.service" /etc/systemd/system/
install -m 0644 "$FILES_DIR/amastan-stack.service" /etc/systemd/system/
# Host firewall (F-004): default-deny inbound per interface, before the stack starts.
# Before Setup only loopback, established traffic, ICMP and DHCP replies pass.
FW_SCRIPT=$REPO_OPT/packaging/host/firewall/amastan-host-firewall.sh
[[ -f $FW_SCRIPT ]] || die "packaging/host/firewall/amastan-host-firewall.sh not shipped"
chmod 0755 "$FW_SCRIPT"
# W9-1e: the one writer of the management egress state (/run/amastan/egress/mgmt-egress.json).
chmod 0755 "$REPO_OPT/packaging/host/firewall/amastan-egress-state-write"
install -m 0644 "$FILES_DIR/amastan-host-firewall.service" /etc/systemd/system/
FW_DIR=$REPO_OPT/packaging/host/firewall
install -m 0644 "$FW_DIR/amastan-host-firewall-check.service" "$FW_DIR/amastan-host-firewall-check.timer" /etc/systemd/system/
# Docker (container restore) and the stack start only with the baseline live (W1-D review P1, P2-1).
install -d -m 0755 /etc/systemd/system/docker.service.d /etc/systemd/system/amastan-stack.service.d
install -m 0644 "$FW_DIR/docker.service.d-amastan-host-firewall.conf" \
  /etc/systemd/system/docker.service.d/10-amastan-host-firewall.conf
install -m 0644 "$FW_DIR/amastan-stack.service.d-amastan-host-firewall.conf" \
  /etc/systemd/system/amastan-stack.service.d/10-amastan-host-firewall.conf
# The remote browser's session firewall (installed at Setup by scripts/goblin/install-host-firewall.sh
# into /etc/systemd/system): after the host firewall, retried on failure (W1-I).
install -d -m 0755 /etc/systemd/system/goblin-session-firewall.service.d
install -m 0644 "$FW_DIR/goblin-session-firewall.service.d-10-amastan.conf" \
  /etc/systemd/system/goblin-session-firewall.service.d/10-amastan.conf
# network-online waits for the management interface (route, DNS) after Setup, else any link:
# a data NIC down at boot does not hold Docker (W1-I).
chmod 0755 "$FW_DIR/amastan-wait-online"
install -d -m 0755 /etc/systemd/system/systemd-networkd-wait-online.service.d
install -m 0644 "$FILES_DIR/systemd-networkd-wait-online.service.d-90-amastan.conf" \
  /etc/systemd/system/systemd-networkd-wait-online.service.d/90-amastan.conf
systemctl disable ufw.service 2>/dev/null || true
# Host agent: the Admin UI's bridge for the Admin UI name and support access
# status (internal/agent). Binary installed by 015-build-amastan-cli.sh.
install -m 0644 "$FILES_DIR/amastan-agent.service" /etc/systemd/system/
# Classify token lifetime (D5): daily check, stack restart only when < 30 days remain.
install -m 0755 "$FILES_DIR/amastan-token-renew" /usr/local/sbin/amastan-token-renew
install -m 0644 "$FILES_DIR/amastan-token-renew.service" "$FILES_DIR/amastan-token-renew.timer" /etc/systemd/system/
# CA activation (W2-PF11): the certificate manager has no Docker socket; this root step, started
# by its marker, re-signs Goblin's certificate, restarts Goblin and reloads HAProxy.
install -m 0755 "$FILES_DIR/amastan-ca-activated" /usr/local/sbin/amastan-ca-activated
install -m 0644 "$FILES_DIR/amastan-ca-activated.path" "$FILES_DIR/amastan-ca-activated.service" /etc/systemd/system/
# Appliance self-test: the unit under config/systemd/ is the lab one (user swg,
# /home/swg/swg-project). Ship a root unit for /opt/amastan and its timer
# (10 minutes after boot, then daily); amastan-stack-up also queues a run.
install -m 0644 "$FILES_DIR/amastan-selftest.service" /etc/systemd/system/
if [[ -f $REPO_OPT/config/systemd/amastan-selftest.timer ]]; then
  install -m 0644 "$REPO_OPT/config/systemd/amastan-selftest.timer" /etc/systemd/system/
fi
systemctl daemon-reload
systemctl enable amastan-stack.service
systemctl enable amastan-host-firewall.service amastan-host-firewall-check.timer
# W9-1e: a running firewall picks up its new rules (the mgmt-egress drop) and RuntimeDirectory=
# before the next verify --baseline. try-restart: a no-op at image build (not running yet).
systemctl try-restart amastan-host-firewall.service
systemctl enable amastan-agent.service
systemctl enable amastan-token-renew.timer
systemctl enable amastan-ca-activated.path
if [[ -f /etc/systemd/system/amastan-selftest.timer ]]; then
  systemctl enable amastan-selftest.timer
fi

systemctl daemon-reload
systemctl enable amastan-bootstrap-stage.service
systemctl enable amastan-grow-root.service
systemctl enable amastan-data-disk-boot.service
systemctl enable amastan-luks-reencrypt-resume.service

echo "01-install-amastan-host: OK"