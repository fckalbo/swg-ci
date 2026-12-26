#!/usr/bin/env bash
# KVM image build driver (run on a host with /dev/kvm — not cloud CI).
# Usage: build-qcow2.sh [--print|--dev] [--iso PATH] [--memory MB] [--keep-on-error] ...
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/productization/image/lib-packer-build.sh
source "$REPO_ROOT/scripts/productization/image/lib-packer-build.sh"
HTTP_DIR="$REPO_ROOT/packaging/image/http"
ARTIFACTS="${IMAGE_ARTIFACTS_DIR:-$REPO_ROOT/packaging/image/artifacts}"
BOOTSTRAP_KEY="$HTTP_DIR/bootstrap-luks.key"
EFI_FIRMWARE_CODE="${IMAGE_EFI_FIRMWARE_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
EFI_FIRMWARE_VARS="${IMAGE_EFI_FIRMWARE_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
SOURCE_ARCHIVE_MIN_BYTES="${IMAGE_SOURCE_ARCHIVE_MIN_BYTES:-1048576}"
ISO_URL_DEFAULT="https://releases.ubuntu.com/noble/ubuntu-24.04.5-live-server-amd64.iso"
ISO_SHA256_PINNED="97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8"

VERSION=""
PRINT_ONLY=0
DEV_BUILD=0
SSH_POLICY="breakglass"
KEEP_ON_ERROR=0
ISO_PATH=""
VM_MEMORY_MB=4096
TOKEN_FILE=""
BG_PUB_FILE=""
RELEASE_PUB_FILE=""
RELEASE_VERSION=""
AI_WEIGHTS_DIR=""
ALLOW_MISSING_AI_WEIGHTS=0
EDITION=""
GRUB_PBKDF2_FILE=""
BOOT_MENU_FROM_CONSOLE=0
PROOF_BUILD=0
# Signed offline updates (W4-U): customer images trust only this committed key (the founder's release
# public key); the CI stub is never accepted.
RELEASE_PUB_COMMITTED="$REPO_ROOT/config/release/cosign.pub"
RELEASE_PUB_STUB="$REPO_ROOT/tests/fixtures/supply-chain/cosign-stub.pub"
# Support access (breakglass, FINDING SUPPORT-KEY-NOT-REQUIRED): customer Community images trust only this
# committed key (the founder's support-access public key, never a test key). Lite still takes
# IMAGE_BREAKGLASS_PUBKEY_FILE (FINDING LITE-SUPPORT-KEY-ANY-FILE, open).
SUPPORT_PUB_COMMITTED="$REPO_ROOT/config/release/support-access-ed25519.pub"

die() { printf 'build-qcow2: %s\n' "$*" >&2; exit 1; }
log() { printf 'build-qcow2: %s\n' "$*"; }

# Edition (plan D2): one source, two artifacts. Release builds must name it.
# Sets EXPORT_PACK, EXPORT_SKU_FILE, DISK_SIZE, OVF_CPUS. OVF_CPUS is the pack's CPU minimum in Setup
# (appliance-cli/internal/setup/pack.go): an OVA imported as it is must not start below it (proof36: the
# Community OVA had 4 vCPUs, Setup's Community minimum is 6). tests/productization/image/test_ova_pack_cpus.sh
# pins the two together.
resolve_edition() {
  case "$EDITION" in
    lite)
      [[ -z $TOKEN_FILE ]] || die "--edition lite ships no licence token; drop --licence-token / IMAGE_COMMUNITY_TOKEN_FILE"
      [[ -z $AI_WEIGHTS_DIR ]] || die "--edition lite ships no AI weights; drop --ai-weights / IMAGE_AI_WEIGHTS_DIR"
      EXPORT_PACK=lite EXPORT_SKU_FILE=community-lite.env DISK_SIZE=80G OVF_CPUS=4
      ;;
    community)
      EXPORT_PACK=community EXPORT_SKU_FILE=community-standard.env DISK_SIZE=150G OVF_CPUS=6
      ;;
    "")
      [[ $DEV_BUILD -eq 1 || $PRINT_ONLY -eq 1 ]] || die "release builds need --edition lite|community"
      EXPORT_PACK=community EXPORT_SKU_FILE=community-standard.env DISK_SIZE=150G OVF_CPUS=6
      ;;
    *) die "unknown edition: $EDITION (want lite|community)" ;;
  esac
}

set_artifact_paths() {
  PACKER_OUTPUT_DIR="$ARTIFACTS/qcow2"
  SOURCE_ARCHIVE="$ARTIFACTS/amastan-source.tar.zst"
  SOURCE_REV="$ARTIFACTS/amastan-source.rev"
  SERIAL_LOG="$ARTIFACTS/serial.log"
  PACKER_LOG_FILE="$ARTIFACTS/packer.log"
}

prepare_packer_output_dir() {
  rm -rf "$PACKER_OUTPUT_DIR"
}

source_archive_is_valid() {
  local size
  [[ -f $SOURCE_ARCHIVE ]] || return 1
  size=$(stat -c%s "$SOURCE_ARCHIVE" 2>/dev/null || stat -f%z "$SOURCE_ARCHIVE")
  [[ "$size" -ge $SOURCE_ARCHIVE_MIN_BYTES ]] || return 1
  command -v zstd >/dev/null 2>&1 || die "zstd required"
  zstd -t "$SOURCE_ARCHIVE" >/dev/null 2>&1 || return 1
  zstd -dc "$SOURCE_ARCHIVE" | tar -tf - scripts/productization/README.md >/dev/null 2>&1 || return 1
}

ensure_source_archive() {
  local need=0
  [[ -f $SOURCE_ARCHIVE ]] || need=1
  [[ -f $SOURCE_REV ]] || need=1
  if [[ $need -eq 0 ]] && [[ $(<"$SOURCE_REV") == "$GIT_REF" ]] && source_archive_is_valid; then
    log "reuse source archive $SOURCE_ARCHIVE (rev $(<"$SOURCE_REV"))"
    return 0
  fi
  if [[ $need -eq 0 ]] && [[ $(<"$SOURCE_REV") == "$GIT_REF" ]]; then
    log "rebuilding invalid source archive (failed zstd/tar/size check)"
  fi
  log "git archive (allowlist) -> $SOURCE_ARCHIVE (ref $GIT_REF)"
  rm -f "$SOURCE_ARCHIVE"
  # shellcheck source=scripts/productization/image/lib-amastan-source-archive.sh
  source "$REPO_ROOT/scripts/productization/image/lib-amastan-source-archive.sh"
  amastan_git_archive_source "$GIT_REF" "$SOURCE_ARCHIVE"
  printf '%s\n' "$GIT_REF" >"$SOURCE_REV"
  source_archive_is_valid || die "source archive failed validation after build"
}

# W4-OS host-side hardening gates (no full qcow2 required): exceptions/forbidden
# lists must parse, and the Amastan baseline / package checkers must be executable
# before Packer (CIS-aligned subset — not a CIS Level 1 / OpenSCAP run).
verify_hardening_hooks() {
  local cis="$REPO_ROOT/packaging/image/scripts/check-cis-l1.sh"
  local oscap="$REPO_ROOT/packaging/image/scripts/check-cis-oscap.sh"
  local pkg="$REPO_ROOT/packaging/image/scripts/check-package-set.sh"
  local exc="$REPO_ROOT/packaging/image/cis-exceptions.txt"
  local oexc="$REPO_ROOT/packaging/image/cis-oscap-exceptions.txt"
  local pin="$REPO_ROOT/packaging/image/cis-oscap.pin"
  local forb="$REPO_ROOT/packaging/image/package-forbidden.txt"
  [[ -x $cis ]] || die "missing executable $cis"
  [[ -x $oscap ]] || die "missing executable $oscap"
  [[ -x $pkg ]] || die "missing executable $pkg"
  [[ -f $exc ]] || die "missing $exc"
  [[ -f $oexc ]] || die "missing $oexc"
  [[ -f $pin ]] || die "missing $pin"
  [[ -f $forb ]] || die "missing $forb"
  "$cis" --validate-exceptions "$exc" || die "cis-exceptions.txt failed validation"
  "$oscap" --validate-exceptions "$oexc" || die "cis-oscap-exceptions.txt failed OpenSCAP gate validation"
  "$pkg" --validate-list "$forb" || die "package-forbidden.txt failed validation"
  log "hardening hooks OK (check-cis-l1.sh + check-cis-oscap.sh + check-package-set.sh)"
}

verify_build_firmware() {
  [[ -r $EFI_FIRMWARE_CODE ]] || die "UEFI build requires OVMF code flash (install ovmf): $EFI_FIRMWARE_CODE"
  [[ -r $EFI_FIRMWARE_VARS ]] || die "UEFI build requires OVMF vars flash (install ovmf): $EFI_FIRMWARE_VARS"
  log "UEFI firmware: code=$EFI_FIRMWARE_CODE vars=$EFI_FIRMWARE_VARS"
}

print_failure_artifacts() {
  log "Build failed — artifact paths:"
  log "  serial console: $SERIAL_LOG"
  log "  packer log:     $PACKER_LOG_FILE"
  log "  packer output:  $PACKER_OUTPUT_DIR"
  log "  build artifacts: $ARTIFACTS"
  if [[ -f $SERIAL_LOG ]]; then
    log "serial.log tail (last 40 lines):"
    tail -n 40 "$SERIAL_LOG" >&2 || true
  fi
}

usage() {
  cat <<'EOF'
Usage: build-qcow2.sh [options]

Options:
  --print              packer validate only; no KVM build
  --dev                dev watermark tokens/keys (no production ceremony files)
  --version VER        output qcow2 version tag (default: git describe)
  --ssh-policy POL     breakglass (default) | none
  --iso PATH           local Ubuntu 24.04.5 live-server ISO (SHA-256 must match pin)
  --memory MB          guest RAM (default 4096)
  --keep-on-error      packer -on-error=abort (keep VM/disk for inspection)
  --artifacts-dir DIR  alternate artifacts root (default packaging/image/artifacts)
  --edition lite|community
                       release edition (plan D2). lite: no AI weights, no licence token,
                       no Community-only container images, 80G disk. community: shipped
                       Community Standard token and AI weights, 150G disk (Setup's floor).
                       Setup skips its Pack screen (the image carries /etc/amastan/edition).
                       Output: amastan-<edition>-<version>.qcow2 + .sha256
  --licence-token PATH built-in Community licence token (also IMAGE_COMMUNITY_TOKEN_FILE)
  --breakglass-pub PATH support-access (breakglass) verify key, an Ed25519 PEM public key (also
                       IMAGE_BREAKGLASS_PUBKEY_FILE). Customer Community images always carry the
                       committed config/release/support-access-ed25519.pub (the founder's
                       support-access public key, never a test key) and the build fails without it;
                       there this option is refused: proof builds need it (the QA test key), --dev
                       may name one. Lite still takes it (required for Lite release builds).
  --release-version VER installed release version for signed updates (/etc/amastan/release.env
                       AMASTAN_RELEASE_VERSION; the updater refuses bundles that are not newer).
                       r<major>.<minor>.<patch>[+N]. Default: --version when it has that shape;
                       release builds fail without one (proof builds name images r1.1.0-p<sha>).
  --release-pub PATH   proof builds only: the QA test public key signed updates trust (installed at
                       /etc/amastan/release/cosign.pub; also IMAGE_RELEASE_PUBKEY_FILE). Customer images
                       always carry config/release/cosign.pub (the founder's release public key) and the
                       build fails without it. Never the CI stub, never a private key.
  --ai-weights DIR     ai-lite weights to ship (edge_ai/ and heavy_ai/, each model.onnx +
                       tokenizer/; also IMAGE_AI_WEIGHTS_DIR). Required: without them the
                       gateway fails closed on every request.
  --allow-missing-ai-weights  development builds only: ship without weights
  --grub-pbkdf2-file PATH boot-menu password hash for GRUB user amastan (a
                       grub.pbkdf2.sha512.* hash from grub-mkpasswd-pbkdf2; never the
                       password; also IMAGE_GRUB_PBKDF2_FILE). Proof builds pass a test
                       hash. Without it a release image ships a random hash nobody holds
                       (default, design B: Setup leaves it; recovery by rescue media);
                       --dev skips the lock (warning).
  --proof-build        a QA proof build, never for customers: the only build that accepts
                       --grub-pbkdf2-file (a supplied hash stays for the life of the box
                       under design B). Marks the image: /etc/amastan/proof-build,
                       proof_build=yes in /etc/amastan/image-policy, a PROOF BUILD line in
                       /etc/issue and in the Setup summary. Needs --release-pub (its updates
                       trust the QA test key, never the release key).
  --boot-menu-password-from-console
                       design A, off by default: Setup sets the boot-menu password to the
                       console password (writes /etc/amastan/boot-menu-password = console).
                       The console password then becomes a root credential whose hash sits
                       on the unencrypted /boot; see the W1-D report before using it.

Release build env:
  IMAGE_COMMUNITY_TOKEN_FILE
  IMAGE_BREAKGLASS_PUBKEY_FILE  Lite, proof and --dev builds (see --breakglass-pub); Community customer
                              images carry config/release/support-access-ed25519.pub
  IMAGE_GRUB_PBKDF2_FILE
  IMAGE_RELEASE_PUBKEY_FILE   proof builds only (see --release-pub)
  IMAGE_RELEASE_VERSION       see --release-version
  IMAGE_GO                optional host Go binary (default: PATH go, else ~/.local/go/bin/go)

Logs (under packaging/image/artifacts/, never inside qcow2/):
  packer.log   — PACKER_LOG=1 + tee
  serial.log   — QEMU -serial file
  amastan-source.tar.zst — host archive for file provisioner

QEMU disk output (Packer may delete on -force):
  packaging/image/artifacts/qcow2/

Installer logs on autoinstall failure:
  With --keep-on-error, mount the qcow2 and copy /var/log/installer/
  or run: scripts/productization/image/collect-install-logs.sh <qcow2-path>

After a successful edition build, export-appliance-formats.sh writes raw, VHDX
and OVA next to the qcow2 (each with .sha256; optional IMAGE_RELEASE_SIGNING_KEY
uses the W4-S sign-release-blob hook).
EOF
}

verify_iso_sha256() {
  local iso=$1
  [[ -r $iso ]] || die "ISO not readable: $iso"
  local got
  got=$(sha256sum "$iso" | awk '{print $1}')
  if [[ "$got" != "$ISO_SHA256_PINNED" ]]; then
    die "ISO SHA-256 mismatch (got $got, expected $ISO_SHA256_PINNED)"
  fi
  log "ISO SHA-256 pin OK: $got"
}

iso_url_for_packer() {
  local iso=$1
  if [[ "$iso" == /* ]]; then
    printf 'file://%s' "$iso"
  else
    printf 'file://%s/%s' "$(pwd)" "$iso"
  fi
}

resolve_host_go() {
  local g=""
  if [[ -n ${IMAGE_GO:-} ]]; then
    g=$IMAGE_GO
  elif command -v go >/dev/null 2>&1; then
    g=$(command -v go)
  elif [[ -x ${HOME}/.local/go/bin/go ]]; then
    g="${HOME}/.local/go/bin/go"
  fi
  [[ -n $g && -x $g ]] || return 1
  printf '%s' "$g"
}

host_go_version_ok() {
  local g=$1 ver major minor
  ver=$("$g" version | sed -n 's/^go version go\([0-9.]*\).*/\1/p')
  major=${ver%%.*}
  ver=${ver#*.}
  minor=${ver%%.*}
  (( major > 1 || (major == 1 && minor >= 23) ))
}

stage_amastan_payload() {
  local payload="$ARTIFACTS/amastan-payload"
  local work gobin
  rm -rf "$payload"
  mkdir -p "$payload/bin"
  gobin=$(resolve_host_go) || die "host Go >= 1.23 required (set IMAGE_GO, install go, or ~/.local/go/bin/go)"
  host_go_version_ok "$gobin" || die "host Go too old for appliance-cli ($("$gobin" version); need >= 1.23)"
  work=$(mktemp -d "$ARTIFACTS/payload-src.XXXXXX")
  trap 'rm -rf "$work"' RETURN
  zstd -dc "$SOURCE_ARCHIVE" | tar -xf - -C "$work" appliance-cli
  export CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
  # The console and `amastan status` show this version (internal/buildinfo).
  local ldflags="-buildid= -X github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/buildinfo.Version=${VERSION}"
  (
    cd "$work/appliance-cli"
    "$gobin" build -trimpath -ldflags="$ldflags" -o "$payload/bin/amastan" ./cmd/amastan
    "$gobin" build -trimpath -ldflags="$ldflags" -o "$payload/bin/amastan-priv" ./cmd/amastan-priv
    "$gobin" build -trimpath -ldflags="$ldflags" -o "$payload/bin/amastan-agent" ./cmd/amastan-agent
    if [[ -d ./cmd/amastan-breakglass ]]; then
      "$gobin" build -trimpath -ldflags="$ldflags" -o "$payload/bin/amastan-breakglass" ./cmd/amastan-breakglass
      "$gobin" build -trimpath -ldflags="$ldflags" -o "$payload/bin/amastan-support-menu" ./cmd/amastan-support-menu
    fi
  )
  if [[ -n $TOKEN_FILE && -r $TOKEN_FILE && $TOKEN_FILE != /dev/null ]]; then
    install -m 0600 "$TOKEN_FILE" "$payload/community.token"
  else
    : >"$payload/community.token"
    chmod 0600 "$payload/community.token"
  fi
  # BG_PUB_FILE: on Lite the file named by IMAGE_BREAKGLASS_PUBKEY_FILE; on other builds the key
  # resolve_support_pub chose (customer Community images: the committed support-access key).
  if [[ -n $BG_PUB_FILE && -r $BG_PUB_FILE && $BG_PUB_FILE != /dev/null ]]; then
    install -m 0644 "$BG_PUB_FILE" "$payload/vendor_breakglass_ed25519.pub"
  else
    : >"$payload/vendor_breakglass_ed25519.pub"
    chmod 0644 "$payload/vendor_breakglass_ed25519.pub"
  fi
  if [[ -n $EDITION ]]; then
    printf '%s\n' "$EDITION" >"$payload/edition"
    chmod 0644 "$payload/edition"
  else
    rm -f "$payload/edition"
  fi
  stage_ai_weights "$payload"
  stage_grub_pbkdf2 "$payload"
  stage_boot_menu_policy "$payload"
  stage_proof_marker "$payload"
  stage_release_pub "$payload"
  stage_release_version "$payload"
  stage_goblin_wheels "$payload" "$work"
  log "staged cli payload: $payload (go=$("$gobin" version))"
}

# Boot-menu password (F-074): 02-stage-appliance-tag.sh passes the payload file to
# install-host-branding.sh --grub-pbkdf2-file. Only the PBKDF2 hash travels, never a password.
# Proof builds are marked in the image (01-install-amastan-host.sh): W1-D re-review NR-2.
stage_proof_marker() {
  local payload=${1:?}
  rm -f "$payload/proof-build"
  [[ $PROOF_BUILD -eq 1 ]] || return 0
  printf 'proof build: the boot-menu hash was supplied at build (known test password); signed updates trust a QA test key; not for customers\n' >"$payload/proof-build"
  chmod 0644 "$payload/proof-build"
  log "WARNING: --proof-build: this image carries a known boot-menu password and is marked PROOF BUILD"
}

# Signed offline updates (W4-U) trust only /etc/amastan/release/cosign.pub (appliance-cli
# update.PinnedCosignPub). Customer images carry the founder's release public key committed at
# config/release/cosign.pub, with no override; proof builds carry the QA test key named by --release-pub
# (its private half stays with QA). A release build without a key fails: its updates could never verify.
resolve_release_pub() {
  if [[ $PROOF_BUILD -eq 1 ]]; then
    [[ -n $RELEASE_PUB_FILE ]] || die "--proof-build needs --release-pub PATH (the QA update test public key)"
  elif [[ -n $RELEASE_PUB_FILE && $DEV_BUILD -ne 1 ]]; then
    die "--release-pub / IMAGE_RELEASE_PUBKEY_FILE is accepted only with --proof-build or --dev (customer images trust config/release/cosign.pub)"
  elif [[ -z $RELEASE_PUB_FILE ]]; then
    if [[ -f $RELEASE_PUB_COMMITTED ]]; then
      RELEASE_PUB_FILE=$RELEASE_PUB_COMMITTED
      # The committed key, not a working-tree edit: the image must carry what review saw.
      if [[ $DEV_BUILD -ne 1 && $PRINT_ONLY -ne 1 ]]; then
        git -C "$REPO_ROOT" ls-files --error-unmatch -- config/release/cosign.pub >/dev/null 2>&1 &&
          git -C "$REPO_ROOT" diff --quiet HEAD -- config/release/cosign.pub ||
          die "config/release/cosign.pub must be committed and unmodified (customer images carry the committed key)"
      fi
    elif [[ $DEV_BUILD -eq 1 || $PRINT_ONLY -eq 1 ]]; then
      log "WARNING: no release public key: signed updates cannot verify on this image (development build)"
      return 0
    else
      die "customer images need the release public key committed at config/release/cosign.pub (the founder's key; never a test key)"
    fi
  fi
  validate_release_pub "$RELEASE_PUB_FILE"
}

# One PEM public key that parses, never a private key, never the CI stub.
validate_release_pub() {
  local f=${1:?} got stub
  [[ -f $f && -r $f ]] || die "release public key not readable: $f"
  (( $(stat -c %s "$f") <= 8192 )) || die "release public key file too large: $f"
  if grep -q 'PRIVATE KEY' "$f"; then
    die "release key file holds a PRIVATE key: $f (give the public key only)"
  fi
  [[ $(grep -c -- '-----BEGIN PUBLIC KEY-----' "$f") -eq 1 ]] || die "release key must hold exactly one PEM PUBLIC KEY block: $f"
  command -v openssl >/dev/null 2>&1 || die "openssl required to check the release public key"
  openssl pkey -pubin -in "$f" -noout 2>/dev/null || die "release public key does not parse: $f"
  got=$(openssl pkey -pubin -in "$f" -outform DER 2>/dev/null | sha256sum | cut -c1-64)
  if [[ -f $RELEASE_PUB_STUB ]]; then
    stub=$(openssl pkey -pubin -in "$RELEASE_PUB_STUB" -outform DER 2>/dev/null | sha256sum | cut -c1-64)
    [[ $got != "$stub" ]] || die "release public key is the CI stub (tests/fixtures/supply-chain/cosign-stub.pub): never in an image"
  fi
}

stage_release_pub() {
  local payload=${1:?}
  rm -f "$payload/release-cosign.pub"
  [[ -n $RELEASE_PUB_FILE ]] || return 0
  install -m 0644 "$RELEASE_PUB_FILE" "$payload/release-cosign.pub"
  if [[ $PROOF_BUILD -eq 1 ]]; then
    log "WARNING: --proof-build: signed updates on this image trust the QA test key $(sha256sum <"$RELEASE_PUB_FILE" | cut -c1-16)"
  else
    log "staged release public key $(sha256sum <"$RELEASE_PUB_FILE" | cut -c1-16) from ${RELEASE_PUB_FILE#"$REPO_ROOT"/}"
  fi
}

# Support access (breakglass): the box verifies support bundles with
# /etc/amastan/breakglass/vendor_breakglass_ed25519.pub (appliance-cli internal/breakglass, PEM SPKI Ed25519).
# Customer Community images carry the founder's support-access public key committed at
# config/release/support-access-ed25519.pub, with no override; proof builds carry the QA test key named by
# --breakglass-pub. Not called for Lite (FINDING LITE-SUPPORT-KEY-ANY-FILE, open).
resolve_support_pub() {
  if [[ $PROOF_BUILD -eq 1 ]]; then
    [[ -n $BG_PUB_FILE ]] || die "--proof-build needs --breakglass-pub PATH (the QA support-access test public key)"
  elif [[ -n $BG_PUB_FILE && $DEV_BUILD -ne 1 ]]; then
    die "--breakglass-pub / IMAGE_BREAKGLASS_PUBKEY_FILE is accepted only with --proof-build or --dev (customer Community images trust config/release/support-access-ed25519.pub)"
  elif [[ -z $BG_PUB_FILE ]]; then
    if [[ -f $SUPPORT_PUB_COMMITTED ]]; then
      BG_PUB_FILE=$SUPPORT_PUB_COMMITTED
      # The committed key, not a working-tree edit: the image must carry what review saw.
      if [[ $DEV_BUILD -ne 1 && $PRINT_ONLY -ne 1 ]]; then
        git -C "$REPO_ROOT" ls-files --error-unmatch -- config/release/support-access-ed25519.pub >/dev/null 2>&1 &&
          git -C "$REPO_ROOT" diff --quiet HEAD -- config/release/support-access-ed25519.pub ||
          die "config/release/support-access-ed25519.pub must be committed and unmodified (customer images carry the committed key)"
      fi
    elif [[ $DEV_BUILD -eq 1 || $PRINT_ONLY -eq 1 ]]; then
      log "WARNING: no support-access public key: support access cannot verify on this image (development build)"
      return 0
    else
      die "customer images need the support-access public key committed at config/release/support-access-ed25519.pub (the founder's key; never a test key)"
    fi
  fi
  validate_support_pub "$BG_PUB_FILE"
}

# One PEM SPKI Ed25519 public key that parses, never a private key.
validate_support_pub() {
  local f=${1:?} txt
  [[ -f $f && -r $f ]] || die "support-access public key not readable: $f"
  [[ -s $f ]] || die "support-access public key is empty: $f"
  (( $(stat -c %s "$f") <= 8192 )) || die "support-access public key file too large: $f"
  if grep -q 'PRIVATE KEY' "$f"; then
    die "support-access key file holds a PRIVATE key: $f (give the public key only)"
  fi
  [[ $(grep -c -- '-----BEGIN PUBLIC KEY-----' "$f") -eq 1 ]] || die "support-access key must hold exactly one PEM PUBLIC KEY block: $f"
  command -v openssl >/dev/null 2>&1 || die "openssl required to check the support-access public key"
  openssl pkey -pubin -in "$f" -noout 2>/dev/null || die "support-access public key does not parse: $f"
  txt=$(openssl pkey -pubin -in "$f" -text -noout 2>/dev/null) || die "support-access public key does not parse: $f"
  [[ $txt == "ED25519 Public-Key:"* ]] ||
    die "support-access public key is not an Ed25519 key (the box reads PEM SPKI Ed25519): $f"
  log "support-access public key $(openssl pkey -pubin -in "$f" -outform DER 2>/dev/null | sha256sum | cut -c1-16) from ${f#"$REPO_ROOT"/}"
}

# The installed release version (W4-U): the updater compares every bundle against it and refuses when it is
# missing or unparseable, so a release image must record one. Same grammar as appliance-cli
# update.parseReleaseVersion: optional r/R, 1-3 numeric parts, optional +N.
release_version_ok() { [[ $1 =~ ^[rR]?[0-9]+(\.[0-9]+){0,2}(\+[0-9]+)?$ ]]; }

resolve_release_version() {
  if [[ -n $RELEASE_VERSION ]]; then
    release_version_ok "$RELEASE_VERSION" || die "--release-version must be r<major>.<minor>.<patch>[+N] (got: $RELEASE_VERSION)"
    return 0
  fi
  if release_version_ok "$VERSION"; then
    RELEASE_VERSION=$VERSION
    return 0
  fi
  if [[ $DEV_BUILD -eq 1 || $PRINT_ONLY -eq 1 ]]; then
    log "WARNING: no release version (--version $VERSION is not r<major>.<minor>.<patch>): updates refuse on this image (development build)"
    return 0
  fi
  die "release builds need a release version: --version r<major>.<minor>.<patch>[+N], or --release-version (got --version $VERSION)"
}

stage_release_version() {
  local payload=${1:?}
  rm -f "$payload/release-version"
  [[ -n $RELEASE_VERSION ]] || return 0
  printf '%s\n' "$RELEASE_VERSION" >"$payload/release-version"
  chmod 0644 "$payload/release-version"
  log "installed release version for updates: $RELEASE_VERSION"
}

# Design A only on request: the payload carries the image setting Setup reads.
stage_boot_menu_policy() {
  local payload=${1:?}
  rm -f "$payload/boot-menu-password"
  [[ $BOOT_MENU_FROM_CONSOLE -eq 1 ]] || return 0
  printf 'console\n' >"$payload/boot-menu-password"
  chmod 0644 "$payload/boot-menu-password"
  log "WARNING: --boot-menu-password-from-console: Setup will set the boot-menu password to the console password (design A)"
}

random_grub_pbkdf2() {
  python3 -c 'import hashlib, os
salt = os.urandom(64)
dk = hashlib.pbkdf2_hmac("sha512", os.urandom(32), salt, 2000000, 64)
print("grub.pbkdf2.sha512.2000000.%s.%s" % (salt.hex().upper(), dk.hex().upper()))'
}

stage_grub_pbkdf2() {
  local payload=${1:?} hashes
  rm -f "$payload/grub-pbkdf2"
  # W1-D re-review NR-2: under design B a supplied hash is never replaced, so it is a known
  # boot-menu password for the life of the box: proof builds only.
  if [[ -n $GRUB_PBKDF2_FILE && $PROOF_BUILD -ne 1 ]]; then
    die "--grub-pbkdf2-file is accepted only with --proof-build (a supplied hash stays for the life of the box; release builds get a random hash)"
  fi
  if [[ $PROOF_BUILD -eq 1 && -z $GRUB_PBKDF2_FILE ]]; then
    die "--proof-build needs --grub-pbkdf2-file (the QA test hash)"
  fi
  if [[ -z $GRUB_PBKDF2_FILE ]]; then
    if [[ $DEV_BUILD -eq 1 || $PRINT_ONLY -eq 1 ]]; then
      log "WARNING: no --grub-pbkdf2-file: the image boot menu has no password (development build)"
      return 0
    fi
    # Design B (default, CTO ruling after W1-D fix round 3): the image locks the boot menu
    # with a hash of a random password that is never written anywhere, and Setup leaves it.
    # 2 000 000 PBKDF2 rounds, the same work factor as Setup (W1-D review P2-4).
    hashes=$(random_grub_pbkdf2) || die "cannot generate the random boot-menu hash (python3 hashlib)"
    ( umask 077; printf 'password_pbkdf2 amastan %s\n' "$hashes" >"$payload/grub-pbkdf2" )
    log "staged a random boot-menu hash (nobody holds its password; Setup sets the console password)"
    return 0
  fi
  [[ -r $GRUB_PBKDF2_FILE ]] || die "grub pbkdf2 file not readable: $GRUB_PBKDF2_FILE"
  hashes=$(grep -oE 'grub\.pbkdf2\.sha512\.[0-9]+\.[0-9A-Fa-f]+\.[0-9A-Fa-f]+' "$GRUB_PBKDF2_FILE" | sort -u || true)
  [[ -n $hashes ]] || die "grub pbkdf2 file has no grub.pbkdf2.sha512 hash: $GRUB_PBKDF2_FILE"
  [[ $(printf '%s\n' "$hashes" | wc -l) -eq 1 ]] || die "grub pbkdf2 file holds more than one hash: $GRUB_PBKDF2_FILE"
  ( umask 077; printf 'password_pbkdf2 amastan %s\n' "$hashes" >"$payload/grub-pbkdf2" )
  log "staged boot-menu password hash (GRUB user amastan)"
}

# Goblin's host firewall venv: download the hash-pinned wheels here (CPython 3.12,
# the guest's Python) and install offline in the guest. Downloading inside the build
# VM ran at ~3 kB/s and timed out twice on rc12.
stage_goblin_wheels() {
  local payload=${1:?} work=${2:?} req dest
  [[ $PRINT_ONLY -eq 1 ]] && return 0
  zstd -dc "$SOURCE_ARCHIVE" | tar -xf - -C "$work" third_party/goblin/deploy/appliance/requirements.txt
  req="$work/third_party/goblin/deploy/appliance/requirements.txt"
  dest="$payload/goblin-wheels"
  mkdir -p "$dest"
  python3 -m pip download --quiet --disable-pip-version-check --require-hashes --no-deps \
    --only-binary=:all: --python-version 3.12 --implementation cp --abi cp312 \
    --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 \
    --platform manylinux1_x86_64 --platform manylinux_2_5_x86_64 \
    -r "$req" -d "$dest" || die "cannot download Goblin wheels (pip download on the build host)"
  log "staged Goblin wheels: $(ls "$dest" | wc -l) files, $(du -sh "$dest" | cut -f1)"
}

# ai-lite weights are not in git (var/ai-lite-weights is ignored): the build takes
# them from a local directory and ships them with a SHA-256 manifest the guest checks.
stage_ai_weights() {
  local payload=${1:?} dest
  rm -rf "$payload/ai-lite-weights"
  if [[ ${EDITION:-} == lite ]]; then
    log "edition lite: no AI weights shipped (plan D1)"
    return 0
  fi
  if [[ -z $AI_WEIGHTS_DIR ]]; then
    [[ $ALLOW_MISSING_AI_WEIGHTS == 1 || $DEV_BUILD -eq 1 || $PRINT_ONLY -eq 1 ]] ||
      die "--ai-weights DIR is required (or --allow-missing-ai-weights for a development build)"
    log "WARNING: no ai-lite weights shipped; AI classification stays not-ready and the gateway fails closed"
    return 0
  fi
  local rel
  for rel in edge_ai/model.onnx edge_ai/tokenizer heavy_ai/model.onnx heavy_ai/tokenizer; do
    [[ -e $AI_WEIGHTS_DIR/$rel ]] || die "ai-lite weights incomplete: missing $AI_WEIGHTS_DIR/$rel"
  done
  # W6F-AI-WEIGHTS: Community shipped a page model fixed at 128 tokens while ai-lite sends 256, and
  # every page-model call failed. Refuse weights whose ONNX input length is not ai-lite's (its code
  # defaults: no shipped layout sets AI_LITE_MAX_LENGTH_*). python3 standard library only; a model
  # it cannot read is refused.
  python3 -I "$REPO_ROOT/ai-lite/scripts/check-onnx-input-length.py" "$AI_WEIGHTS_DIR" ||
    die "ai-lite weights refused (input length does not match what ai-lite sends, or a model could not be read; see above): $AI_WEIGHTS_DIR"
  dest="$payload/ai-lite-weights"
  mkdir -p "$dest"
  cp -a "$AI_WEIGHTS_DIR/edge_ai" "$AI_WEIGHTS_DIR/heavy_ai" "$dest/"
  (cd "$dest" && find edge_ai heavy_ai -type f -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
  log "staged ai-lite weights: $(du -sh "$dest" | cut -f1) ($(wc -l <"$dest/SHA256SUMS") files) from $AI_WEIGHTS_DIR"
}

image_bundle_has_artifacts() {
  local dir=$1
  shopt -s nullglob
  local zst=("$dir"/*.tar.zst)
  shopt -u nullglob
  [[ ${#zst[@]} -gt 0 ]]
}

verify_manifest_bundles_complete() {
  local dir=$1
  local manifest="$dir/manifest.json"
  [[ -f $manifest ]] || die "release image export missing manifest: $manifest"
  local lib="$REPO_ROOT/scripts/release/lib-verify-preloaded-images.sh"
  [[ -f $lib ]] || return 0
  # shellcheck source=scripts/release/lib-verify-preloaded-images.sh
  source "$lib"
  amastan_verify_manifest_bundle_files "$manifest" "$dir" || {
    echo "build-qcow2: manifest images missing bundle file" >&2
    return 1
  }
  python3 - "$manifest" <<'PY' || return 1
import json, sys
with open(sys.argv[1]) as f:
    doc = json.load(f)
if not (doc.get("git_ref") or "").strip():
    print("build-qcow2: manifest missing git_ref (export tag for AMASTAN_PRODUCT_IMAGE_TAG)", file=sys.stderr)
    sys.exit(1)
PY
}

# Container bundles were reused whatever commit they came from: rc5-rc13 all shipped
# containers exported from 773fec2a. Reuse only a bundle exported from this commit.
bundle_git_ref() {
  python3 -c "import json,sys; print((json.load(open(sys.argv[1])).get('git_ref') or '').strip())" "$1/manifest.json" 2>/dev/null
}

stage_image_bundles() {
  mkdir -p "$IMAGE_BUNDLE_DIR"
  if image_bundle_has_artifacts "$IMAGE_BUNDLE_DIR"; then
    local have
    have=$(bundle_git_ref "$IMAGE_BUNDLE_DIR")
    if [[ -n $have && $have == "$GIT_REF" ]]; then
      log "reuse image bundles under $IMAGE_BUNDLE_DIR (exported from $have)"
      verify_manifest_bundles_complete "$IMAGE_BUNDLE_DIR" || \
        die "incomplete image bundle under $IMAGE_BUNDLE_DIR"
      return 0
    fi
    [[ $DEV_BUILD -eq 1 ]] && { log "WARNING: dev build reuses image bundles from ${have:-unknown}, not $GIT_REF"; return 0; }
    log "image bundles under $IMAGE_BUNDLE_DIR are from ${have:-unknown}, not $GIT_REF: exporting again"
    find "$IMAGE_BUNDLE_DIR" -maxdepth 1 -type f \( -name '*.tar.zst' -o -name 'manifest.json' \) -delete
  fi
  if [[ $DEV_BUILD -eq 1 ]]; then
    log "WARNING: dev build — no image preload; appliance will need network or manual bundles"
    log "dev build: no image bundles yet (03-preload-images will skip)"
    return 0
  fi
  [[ -x $REPO_ROOT/scripts/release/build-images.sh ]] || \
    die "release build requires scripts/release/build-images.sh"
  [[ -x $REPO_ROOT/scripts/release/export-images.sh ]] || \
    die "release build requires scripts/release/export-images.sh"
  command -v docker >/dev/null 2>&1 || die "release build requires docker for build-images/export-images"
  [[ -x $REPO_ROOT/scripts/release/verify-image-digests.sh ]] || \
    die "release build requires scripts/release/verify-image-digests.sh"
  log "verify-image-digests (Community + Goblin catalog)"
  "$REPO_ROOT/scripts/release/verify-image-digests.sh" || die "verify-image-digests failed — fix digest pins before release export"
  log "build-images (ref $GIT_REF)"
  if ! "$REPO_ROOT/scripts/release/build-images.sh" --ref "$GIT_REF"; then
    die "build-images failed (vendored Goblin build or amastan/* docker build)"
  fi
  log "export-images -> $IMAGE_BUNDLE_DIR (ref $GIT_REF, pack ${EXPORT_PACK})"
  AMASTAN_PRODUCT_IMAGE_TAG="$GIT_REF" AMASTAN_COMMUNITY_PACK="$EXPORT_PACK" \
    AMASTAN_COMMUNITY_SKU_FILE="$REPO_ROOT/config/sku/$EXPORT_SKU_FILE" \
    "$REPO_ROOT/scripts/release/export-images.sh" --output "$IMAGE_BUNDLE_DIR" --ref "$GIT_REF"
  image_bundle_has_artifacts "$IMAGE_BUNDLE_DIR" || \
    die "release build requires at least one *.tar.zst under $IMAGE_BUNDLE_DIR (run export-images.sh on host)"
  verify_manifest_bundles_complete "$IMAGE_BUNDLE_DIR" || die "export manifest incomplete vs bundles"
  if [[ -f $IMAGE_BUNDLE_DIR/manifest.json ]]; then
    bundle_bytes=$(python3 -c "import json; print(json.load(open('$IMAGE_BUNDLE_DIR/manifest.json')).get('bundle_bytes',0))")
    log "image bundle compressed size: ${bundle_bytes:-unknown} bytes"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --print) PRINT_ONLY=1; shift ;;
    --dev) DEV_BUILD=1; shift ;;
    --keep-on-error) KEEP_ON_ERROR=1; shift ;;
    --ssh-policy) shift; SSH_POLICY=${1:?}; shift ;;
    --version) shift; VERSION=${1:?}; shift ;;
    --iso) shift; ISO_PATH=${1:?}; shift ;;
    --memory) shift; VM_MEMORY_MB=${1:?}; shift ;;
    --artifacts-dir)
      shift
      ARTIFACTS=${1:?}
      case "$ARTIFACTS" in
        /*) ;;
        *) ARTIFACTS="$REPO_ROOT/$ARTIFACTS" ;;
      esac
      shift
      ;;
  --licence-token) shift; TOKEN_FILE=${1:?}; shift ;;
  --breakglass-pub) shift; BG_PUB_FILE=${1:?}; shift ;;
  --release-pub) shift; RELEASE_PUB_FILE=${1:?}; shift ;;
  --release-version) shift; RELEASE_VERSION=${1:?}; shift ;;
  --ai-weights) shift; AI_WEIGHTS_DIR=${1:?}; shift ;;
  --edition) shift; EDITION=${1:?}; shift ;;
  --allow-missing-ai-weights) shift; ALLOW_MISSING_AI_WEIGHTS=1 ;;
  --grub-pbkdf2-file) shift; GRUB_PBKDF2_FILE=${1:?}; shift ;;
  --boot-menu-password-from-console) shift; BOOT_MENU_FROM_CONSOLE=1 ;;
  --proof-build) shift; PROOF_BUILD=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $VERSION ]] || VERSION=$(git -C "$REPO_ROOT" describe --tags --always 2>/dev/null || echo dev)
GIT_REF=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)
set_artifact_paths

TOKEN_FILE="${IMAGE_COMMUNITY_TOKEN_FILE:-${TOKEN_FILE:-}}"
AI_WEIGHTS_DIR="${IMAGE_AI_WEIGHTS_DIR:-${AI_WEIGHTS_DIR:-}}"
resolve_edition
IMAGE_BUNDLE_DIR="$ARTIFACTS/images-${EDITION:-dev}"
if [[ $DEV_BUILD -eq 0 && $EDITION != lite ]]; then
  [[ -n $TOKEN_FILE && -r $TOKEN_FILE ]] || die "set IMAGE_COMMUNITY_TOKEN_FILE for release builds (or use --dev)"
fi

BG_PUB_FILE="${IMAGE_BREAKGLASS_PUBKEY_FILE:-${BG_PUB_FILE:-}}"
case "$SSH_POLICY" in
  none|breakglass) ;;
  *) die "unknown ssh-policy: $SSH_POLICY" ;;
esac
if [[ $EDITION == lite ]]; then
  # Lite unchanged (CTO ruling; FINDING LITE-SUPPORT-KEY-ANY-FILE stays open): any readable file.
  if [[ $DEV_BUILD -eq 0 ]]; then
    [[ -n $BG_PUB_FILE && -r $BG_PUB_FILE ]] || die "set IMAGE_BREAKGLASS_PUBKEY_FILE for release builds (or use --dev)"
  fi
else
  # Community and editionless (dev/print) builds: the committed key, or the test key named for a proof or
  # dev build; stage_amastan_payload stages the resolved BG_PUB_FILE.
  resolve_support_pub
fi
GRUB_PBKDF2_FILE="${IMAGE_GRUB_PBKDF2_FILE:-${GRUB_PBKDF2_FILE:-}}"
if [[ -n $GRUB_PBKDF2_FILE ]]; then
  [[ -r $GRUB_PBKDF2_FILE ]] || die "grub pbkdf2 file not readable: $GRUB_PBKDF2_FILE"
  [[ $PROOF_BUILD -eq 1 ]] || die "--grub-pbkdf2-file / IMAGE_GRUB_PBKDF2_FILE is accepted only with --proof-build (release builds get a random hash)"
fi
[[ $PROOF_BUILD -eq 0 || -n $GRUB_PBKDF2_FILE ]] || die "--proof-build needs --grub-pbkdf2-file (the QA test hash)"
RELEASE_PUB_FILE="${IMAGE_RELEASE_PUBKEY_FILE:-${RELEASE_PUB_FILE:-}}"
resolve_release_pub
RELEASE_VERSION="${IMAGE_RELEASE_VERSION:-${RELEASE_VERSION:-}}"
resolve_release_version

ISO_URL="$ISO_URL_DEFAULT"
if [[ -n $ISO_PATH ]]; then
  verify_iso_sha256 "$ISO_PATH"
  ISO_URL=$(iso_url_for_packer "$ISO_PATH")
fi

mkdir -p "$ARTIFACTS" "$HTTP_DIR"
: >"$SERIAL_LOG"
chmod 0600 "$SERIAL_LOG" 2>/dev/null || true

if [[ ! -f $BOOTSTRAP_KEY ]]; then
  dd if=/dev/urandom of="$BOOTSTRAP_KEY" bs=64 count=1 status=none
  chmod 0600 "$BOOTSTRAP_KEY"
  log "generated factory bootstrap-luks.key in http dir (single build)"
fi
# Packer http_directory serves packaging/image/http/ — bootstrap must be fetchable over HTTP.
chmod 0600 "$BOOTSTRAP_KEY"

ensure_source_archive
stage_amastan_payload
stage_image_bundles
verify_hardening_hooks

IMAGE_DEV_VAR=false
[[ $DEV_BUILD -eq 1 ]] && IMAGE_DEV_VAR=true
PACKER_ON_ERROR=()
[[ $KEEP_ON_ERROR -eq 1 ]] && PACKER_ON_ERROR=(-on-error=abort)

PACKER_VARS=(
  -var "amastan_version=$VERSION"
  -var "image_dev=$IMAGE_DEV_VAR"
  -var "ssh_policy=$SSH_POLICY"
  -var "git_ref=$GIT_REF"
  -var "bootstrap_luks_key=$BOOTSTRAP_KEY"
  -var "amastan_payload_dir=$ARTIFACTS/amastan-payload"
  -var "amastan_image_bundle_dir=$IMAGE_BUNDLE_DIR"
  -var "disk_size=$DISK_SIZE"
  -var "amastan_source_archive=$SOURCE_ARCHIVE"
  -var "ubuntu_iso_url=$ISO_URL"
  -var "vm_memory_mb=$VM_MEMORY_MB"
  -var "serial_log_path=$SERIAL_LOG"
  -var "packer_output_directory=$PACKER_OUTPUT_DIR"
  -var "efi_firmware_code=$EFI_FIRMWARE_CODE"
  -var "efi_firmware_vars=$EFI_FIRMWARE_VARS"
)

if [[ $PRINT_ONLY -eq 1 ]]; then
  prepare_packer_output_dir
  (cd "$REPO_ROOT" && packer validate "${PACKER_VARS[@]}" packaging/image/packer.pkr.hcl)
  log "pinned ISO: ubuntu-24.04.5-live-server-amd64.iso sha256=$ISO_SHA256_PINNED"
  mkdir -p "$ARTIFACTS"
  export PACKER_LOG=1
  printf 'build-qcow2: PACKER_LOG=1; packer output will tee to %s\n' "$PACKER_LOG_FILE"
  printf 'packer log smoke (build-qcow2 --print)\n' >"$PACKER_LOG_FILE"
  log "packer log path writable: $PACKER_LOG_FILE"
  exit 0
fi

[[ -e /dev/kvm ]] || die "KVM required (/dev/kvm missing)"
command -v packer >/dev/null 2>&1 || die "packer not installed"
verify_build_firmware

packer init "$REPO_ROOT/packaging/image/packer.pkr.hcl"

mkdir -p "$ARTIFACTS"
: >"$PACKER_LOG_FILE"
export PACKER_LOG=1
prepare_packer_output_dir

set +e
(
  cd "$REPO_ROOT"
  packer build -force "${PACKER_ON_ERROR[@]}" "${PACKER_VARS[@]}" packaging/image/packer.pkr.hcl
) 2>&1 | tee -a "$PACKER_LOG_FILE" &
PACKER_PID=$!
amastan_serial_watch_start "$SERIAL_LOG" "$PACKER_PID"
wait "$PACKER_PID"
build_rc=$?
amastan_serial_watch_stop
set -e

if [[ $build_rc -ne 0 ]]; then
  print_failure_artifacts
  if [[ $KEEP_ON_ERROR -eq 1 ]]; then
    log "VM/qcow left in $PACKER_OUTPUT_DIR (on-error=abort) — inspect serial.log and mount qcow for /var/log/installer"
  fi
  exit "$build_rc"
fi

qcow_built="$PACKER_OUTPUT_DIR/amastan-${VERSION}.qcow2"
qcow_link="$ARTIFACTS/amastan-${VERSION}.qcow2"
[[ -f $qcow_built ]] || die "missing packer output: $qcow_built"
if [[ -n $EDITION ]]; then
  # Release artifact name (plan WP7): amastan-<edition>-<version>.qcow2 + .sha256
  named="$PACKER_OUTPUT_DIR/amastan-${EDITION}-${VERSION}.qcow2"
  mv -f "$qcow_built" "$named"
  qcow_built=$named
  qcow_link="$ARTIFACTS/amastan-${EDITION}-${VERSION}.qcow2"
  (cd "$PACKER_OUTPUT_DIR" && sha256sum "$(basename "$named")" >"$(basename "$named").sha256")
  log "sha256: $(cat "$named.sha256")"
fi
ln -sf "qcow2/$(basename "$qcow_built")" "$qcow_link"
log "OK: qcow2 $qcow_built (link: $qcow_link)"

# W4-HW-b: raw + VHDX + OVA next to the qcow2 (sha256; optional IMAGE_RELEASE_SIGNING_KEY).
EXPORT_FMTS="$REPO_ROOT/scripts/productization/image/export-appliance-formats.sh"
[[ -x $EXPORT_FMTS ]] || die "missing executable $EXPORT_FMTS"
export_name=$(basename "$qcow_built" .qcow2)
AMASTAN_OVF_CPUS=${AMASTAN_OVF_CPUS:-$OVF_CPUS} "$EXPORT_FMTS" --qcow2 "$qcow_built" --outdir "$PACKER_OUTPUT_DIR" --name "$export_name"
for ext in raw vhdx ova; do
  art="$PACKER_OUTPUT_DIR/${export_name}.${ext}"
  [[ -f $art ]] || die "format export missing $art"
  ln -sf "qcow2/$(basename "$art")" "$ARTIFACTS/$(basename "$art")"
  [[ -f $art.sha256 ]] && ln -sf "qcow2/$(basename "$art").sha256" "$ARTIFACTS/$(basename "$art").sha256"
  [[ -f $art.sig ]] && ln -sf "qcow2/$(basename "$art").sig" "$ARTIFACTS/$(basename "$art").sig"
done
log "OK: formats raw/vhdx/ova under $PACKER_OUTPUT_DIR (name $export_name)"

log "serial console log: $SERIAL_LOG"
log "packer log: $PACKER_LOG_FILE"
