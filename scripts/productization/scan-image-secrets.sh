#!/usr/bin/env bash
# ST-16 / G2 sanitization gate — scan an extracted rootfs (or chroot path).
# Usage: scan-image-secrets.sh [--print] ROOT
set -euo pipefail

PRINT_ONLY=0
ROOT=""

die() { printf 'scan-image-secrets: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: scan-image-secrets.sh [--print] ROOT

  ROOT   Directory tree representing the appliance rootfs (e.g. mount point).
  --print  List checks and exit 0 without scanning.

Tree walks use find ROOT -xdev -type f (safe on live ROOT=/). Literal grep uses
find -print0 | xargs -0 -r grep. Fails on first forbidden artifact (exit 1).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --print)
      PRINT_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      [[ -z $ROOT ]] || die "unexpected argument: $1"
      ROOT=$1
      shift
      ;;
  esac
done

# Prefix stripped from find results to get ROOT-relative paths. ROOT=/ must give "opt/...", not "/opt/...".
ROOT_STRIP=${ROOT%/}
[[ -n $ROOT ]] || die "ROOT directory required"

if [[ $PRINT_ONLY -eq 1 ]]; then
  cat <<'EOF'
Checks (under ROOT):
  - 192.168.122.* anywhere under /opt/amastan (except this script under opt/amastan when shipped)
  - vendor / breakglass private keys; JWT private keys; .env (not .env.example)
  - Community edition (/etc/amastan/edition): the licence keyring holds only amastan-2026-2.pub
  - any private key under /etc/amastan/release (signed-update key is public only)
  - ADMIN_DEV_PASSWORD=<non-empty> assignments (bare name in source is allowed)
  - user swg or build users
  - SWG_LAB_SELF_LICENSE; /etc/amastan/lab-appliance
  - any authorized_keys file (except under home/packer when SCAN_LIVE_BUILD_USER=packer in-build only)
  - ssh enabled/unmasked when image-policy ssh_policy=breakglass
  - bash history; SSH host keys at ship time; non-empty machine-id
  - persistent journald files under var/log/journal (build logs must not ship)
  - cloud-init leftovers
  - /etc/crypttab cryptroot mapping (G1)
  - LUKS key files mode 0600 (not group/other readable)
EOF
  exit 0
fi

[[ -d $ROOT ]] || die "ROOT is not a directory: $ROOT"
# Packer build staging (W4-HW-d) holds the built-in licence token: it must never ship.
[[ ! -e $ROOT_STRIP/var/lib/amastan-build ]] || die "build staging var/lib/amastan-build left in the image"

LIVE_BUILD_USER="${SCAN_LIVE_BUILD_USER:-}"
if [[ -n $LIVE_BUILD_USER ]]; then
  [[ $LIVE_BUILD_USER == packer ]] || die "SCAN_LIVE_BUILD_USER must be packer (got: $LIVE_BUILD_USER)"
fi

fail() { printf 'scan-image-secrets: FAIL: %s\n' "$*" >&2; exit 1; }

p() { printf '%s/%s' "${ROOT%/}" "${1#/}"; }

# Live scans use ROOT=/; never walk proc/sys (blocking FIFOs). Fake roots use one fs — -xdev is harmless.
root_regular_files() {
  find "$ROOT" -xdev -type f -print0 2>/dev/null
}

authorized_keys_exempt() {
  local rel=$1
  [[ -n $LIVE_BUILD_USER ]] || return 1
  [[ $rel == home/$LIVE_BUILD_USER/* ]] || return 1
  return 0
}

OPT_AMASTAN="$(p opt/amastan)"
SCANNER_SHIPPED_REL=opt/amastan/scripts/productization/scan-image-secrets.sh

# Vendored Goblin ships literal lab bind/refusal constants (not deployable lab topology).
lab_ip_allowed_under_opt_amastan() {
  case "$1" in
    opt/amastan/third_party/goblin/control/network.py|opt/amastan/third_party/goblin/control/bind.py)
      return 0
      ;;
    # Host firewall script: its only match is the line that refuses those bind addresses.
    opt/amastan/third_party/goblin/scripts/g0-session-firewall.sh)
      return 0
      ;;
  esac
  return 1
}

if [[ -d $OPT_AMASTAN ]]; then
  hit=""
  while IFS= read -r -d '' f; do
    rel=${f#"$ROOT_STRIP"/}
    [[ $rel == "$SCANNER_SHIPPED_REL" ]] && continue
    lab_ip_allowed_under_opt_amastan "$rel" && continue
    if grep -qE '192\.168\.122\.' "$f" 2>/dev/null; then
      hit=$f
      break
    fi
  done < <(find "$OPT_AMASTAN" -xdev -type f -print0 2>/dev/null)
  [[ -n $hit ]] && fail "lab IP octet 192.168.122.* under /opt/amastan ($hit)"
fi

for rel in config/license/vendor_ed25519.pem opt/amastan/config/license/vendor_ed25519.pem; do
  [[ ! -e $(p "$rel") ]] || fail "vendor private key present at /$rel"
done

for rel in \
  etc/amastan/breakglass/vendor_breakglass_ed25519.pem \
  opt/amastan/config/license/vendor_breakglass_ed25519.pem; do
  [[ ! -e $(p "$rel") ]] || fail "breakglass private key present at /$rel"
done

# Signed offline updates (W4-U): the image carries the release PUBLIC key only.
if [[ -d $(p etc/amastan/release) ]]; then
  while IFS= read -r -d '' f; do
    if grep -q 'PRIVATE KEY' "$f" 2>/dev/null; then
      fail "private key under /etc/amastan/release (/${f#"$ROOT_STRIP"/})"
    fi
  done < <(find "$(p etc/amastan/release)" -xdev -type f -print0 2>/dev/null)
fi

while IFS= read -r -d '' ak; do
  rel=${ak#"$ROOT_STRIP"/}
  authorized_keys_exempt "$rel" && continue
  fail "authorized_keys present at /$rel (breakglass image must not ship keys)"
done < <(find "$ROOT" -xdev -type f -name 'authorized_keys' -print0 2>/dev/null)

if [[ -f $(p etc/amastan/image-policy) ]]; then
  if grep -q '^ssh_policy=breakglass' "$(p etc/amastan/image-policy)"; then
    for unit in ssh.service ssh.socket; do
      if [[ -L "$(p etc/systemd/system/$unit)" ]]; then
        target=$(readlink "$(p etc/systemd/system/$unit)" 2>/dev/null || true)
        case "${target:-}" in
          /dev/null) ;;
          *) fail "ssh unit $unit not masked for breakglass (link=$target)" ;;
        esac
      elif [[ -f "$(p etc/systemd/system/$unit)" ]]; then
        fail "ssh unit $unit not masked for breakglass"
      fi
    done
  fi
fi

while IFS= read -r -d '' f; do
  rel=${f#"$ROOT_STRIP"/}
  case "$rel" in
    */.env.example|*/.env.*.example) continue ;;
    */.env|*/.env.*)
      fail ".env file present at /$rel (only .env.example allowed)"
      ;;
  esac
done < <(find "$ROOT" -xdev -type f -name '.env*' -print0 2>/dev/null)

for rel in config/jwt/private.pem opt/amastan/config/jwt/private.pem; do
  [[ ! -e $(p "$rel") ]] || fail "JWT private key at /$rel"
done

admin_hit=""
while IFS= read -r -d '' f; do
  rel=${f#"$ROOT_STRIP"/}
  case "$rel" in
    */.env.example|*/.env.*.example) continue ;;
    "$SCANNER_SHIPPED_REL") continue ;;
  esac
  if grep -qE 'ADMIN_DEV_PASSWORD=[^[:space:]#]+' "$f" 2>/dev/null; then
    admin_hit=$f
    break
  fi
done < <(root_regular_files)
[[ -n $admin_hit ]] && fail "ADMIN_DEV_PASSWORD assignment in tree ($admin_hit)"

if [[ -f $(p etc/passwd) ]]; then
  if awk -F: '$1=="swg" {found=1} END{exit found?0:1}' "$(p etc/passwd)"; then
    fail "user swg present in /etc/passwd"
  fi
  if grep -E '^build:' "$(p etc/passwd)" >/dev/null 2>&1; then
    fail "build user present in /etc/passwd"
  fi
  if [[ -z $LIVE_BUILD_USER ]]; then
    if awk -F: '$1=="packer" {found=1} END{exit found?0:1}' "$(p etc/passwd)" 2>/dev/null; then
      fail "packer build user present in /etc/passwd"
    fi
  fi
fi

for sfile in etc/sudoers.d/packer-build etc/sudoers.d/packer; do
  [[ ! -e $(p "$sfile") ]] || fail "packer sudoers drop-in at /$sfile"
done

for rel in etc/environment etc/amastan/answers.yaml opt/amastan/.env; do
  f="$(p "$rel")"
  [[ -f $f ]] && grep -q 'SWG_LAB_SELF_LICENSE' "$f" 2>/dev/null && \
    fail "SWG_LAB_SELF_LICENSE set in /$rel"
done

[[ ! -e $(p etc/amastan/lab-appliance) ]] || fail "/etc/amastan/lab-appliance marker present"

for rel in etc/amastan/image-build-in-progress etc/amastan/disposable-vm-test; do
  [[ ! -e $(p "$rel") ]] || fail "host test/build marker present at /$rel"
done

[[ ! -e $(p opt/amastan/config/license/vendor_ed25519.pub) ]] || \
  fail "vendor_ed25519.pub must not ship (licences verify against config/license/keyring/: on Community only amastan-2026-2.pub; on Lite and editionless images the keyring as staged)"

# W8 LICENCE KID (CTO ruling): a Community image's licence keyring is exactly the founder's key, kid
# amastan-2026-2 (scripts/productization/image/lib-licence-keyring.sh stages it). Lite and editionless images keep
# today's keyring (FINDING LITE-OLD-KID).
image_edition=""
if [[ -f $(p etc/amastan/edition) ]]; then
  image_edition=$(tr -d '[:space:]' <"$(p etc/amastan/edition)")
fi
if [[ $image_edition == community ]]; then
  licence_keyring=$(p opt/amastan/config/license/keyring)
  keyring_entries=$({ find "$licence_keyring" -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null || true; } | sort | tr '\n' ' ')
  if [[ $keyring_entries != "amastan-2026-2.pub " || -L $licence_keyring/amastan-2026-2.pub || ! -f $licence_keyring/amastan-2026-2.pub ]]; then
    fail "Community image licence keyring must hold only amastan-2026-2.pub (found: ${keyring_entries:-nothing})"
  fi
fi

if [[ -f $(p etc/crypttab) ]]; then
  if ! grep -qE '^cryptroot[[:space:]]+UUID=' "$(p etc/crypttab)"; then
    fail "/etc/crypttab must map cryptroot to LUKS UUID (G1 first-boot-enrol)"
  fi
fi

for hist in root/.bash_history home/*/.bash_history; do
  f="$(p "$hist")"
  if [[ -f $f ]] && [[ -s $f ]]; then
    fail "non-empty shell history at /$hist"
  fi
done

for hostkey in etc/ssh/ssh_host_ecdsa_key etc/ssh/ssh_host_ed25519_key etc/ssh/ssh_host_rsa_key; do
  [[ ! -e $(p "$hostkey") ]] || fail "SSH host key present at /$hostkey (must generate on first boot)"
done

if [[ -f $(p etc/machine-id) ]] && [[ -s $(p etc/machine-id) ]]; then
  fail "/etc/machine-id must be empty in shipped image"
fi

journal_dir="$(p var/log/journal)"
if [[ -d $journal_dir ]]; then
  while IFS= read -r -d '' jf; do
    rel=${jf#"$ROOT_STRIP"/}
    fail "persistent journal file at /$rel (image must not ship build journals)"
  done < <(find "$journal_dir" -type f -print0 2>/dev/null)
fi

for leftover in var/lib/cloud/instances etc/cloud/cloud.cfg.d/99-installer.cfg; do
  [[ ! -e $(p "$leftover") ]] || fail "cloud-init leftover at /$leftover"
done

while IFS= read -r -d '' keyf; do
  rel=${keyf#"$ROOT_STRIP"/}
  mode=$(stat -c%a "$keyf" 2>/dev/null || echo "")
  omask=$((8#${mode:-777} & 077))
  if [[ $omask -ne 0 ]]; then
    fail "LUKS/key file /$rel must be mode 0600 (got ${mode})"
  fi
done < <(find "$ROOT" -xdev -type f \( -name '*luks*.key' -o -name 'cryptroot.key' -o -name 'bootstrap-luks.key' -o -name 'bootstrap.key' \) -print0 2>/dev/null)

printf 'scan-image-secrets: PASS (%s)\n' "$ROOT"