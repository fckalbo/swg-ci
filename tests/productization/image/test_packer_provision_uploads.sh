#!/usr/bin/env bash
# Every packaging/image provisioner script must source /var/lib/amastan-build/lib-provision.sh (uploaded
# via file provisioner). W4-HW-d: the installed OS mounts /tmp small and noexec, so build staging is
# /var/lib/amastan-build, created before any upload, and every shell step runs through bash.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PKR="$REPO_ROOT/packaging/image/packer.pkr.hcl"
SCRIPTS="$REPO_ROOT/packaging/image/scripts"
STAGE=/var/lib/amastan-build

die() { printf 'test_packer_provision_uploads: %s\n' "$*" >&2; exit 1; }

grep -q "destination = \"$STAGE/lib-provision.sh\"" "$PKR" || \
  die "packer.pkr.hcl missing file provisioner for lib-provision.sh into $STAGE"

if ! grep -A200 'provisioner "shell"' "$PKR" | grep -q '{{ .Vars }}'; then
  die 'shell provisioner execute_command must pass Packer environment_vars via env {{ .Vars }}'
fi
if grep 'execute_command' "$PKR" | grep -q 'sudo -S -E bash'; then
  die 'shell execute_command must use "sudo -S env {{ .Vars }} bash", not sudo -E (env_reset drops vars)'
fi

# /tmp is noexec on the installed OS: Packer's default execute_command runs the uploaded script
# directly (chmod +x /tmp/script_N.sh; /tmp/script_N.sh) and fails with "Permission denied".
python3 - "$PKR" "$STAGE" <<'PY' || die "packer shell/file provisioner order or execute_command is wrong (see above)"
import re, sys
text, stage = open(sys.argv[1]).read(), sys.argv[2]
blocks = [(m.group(1), m.group(2))
          for m in re.finditer(r'^  provisioner "(shell|file)" \{\n(.*?)^  \}\n', text, re.S | re.M)]
if not blocks:
    sys.exit("no provisioner blocks found")
bad = [i for i, (kind, body) in enumerate(blocks)
       if kind == "shell" and not re.search(r"execute_command\s*=\s*\".*\bbash -eu '\{\{ \.Path \}\}'\"", body)]
if bad:
    sys.exit(f"shell provisioners {bad} lack execute_command ... bash -eu '{{{{ .Path }}}}' (noexec /tmp)")
kind, body = blocks[0]
if kind != "shell" or f"install -d -m 0700 -o packer -g packer {stage} " not in body:
    sys.exit(f"first provisioner must create {stage} (0700, owned by packer) before any upload")
for kind, body in blocks:
    if kind == "file":
        dest = re.search(r'destination\s*=\s*"([^"]+)"', body).group(1)
        if not dest.startswith(stage + "/"):
            sys.exit(f"file provisioner uploads to {dest}, not under {stage}/")
PY

# No staging path may fall back to /tmp anywhere in the template or the provisioner scripts.
if grep -nE '/tmp/(amastan-(payload|images|source|extract)|lib-provision|lib-verify-preloaded)' \
    "$PKR" "$SCRIPTS"/*.sh; then
  die "build staging must not use /tmp (noexec, 2G on the installed OS); use $STAGE"
fi

bash "$REPO_ROOT/tests/productization/image/test_packer_guest_env_paths.sh" || die "guest env path test failed"

for s in "$SCRIPTS"/*.sh; do
  base=$(basename "$s")
  [[ $base == lib-provision.sh ]] && continue
  # Host/fixture checkers invoked by 04-harden-os.sh / build-qcow2.sh — not Packer provisioners.
  [[ $base == check-*.sh ]] && continue
  grep -q "source $STAGE/lib-provision.sh" "$s" || die "$base must source $STAGE/lib-provision.sh"
done

# 99-sanitize removes the whole staging directory (licence token inside) and fails on a leftover,
# before the secret scan.
SAN="$SCRIPTS/99-sanitize.sh"
grep -q "^BUILD_STAGE=$STAGE\$" "$SAN" || die "99-sanitize.sh must set BUILD_STAGE=$STAGE"
# shellcheck disable=SC2016  # literal source text
grep -qF 'rm -rf "$BUILD_STAGE" || die' "$SAN" || die "99-sanitize.sh must remove the staging dir and fail on error"
# shellcheck disable=SC2016
grep -qF '[[ ! -e $BUILD_STAGE ]] || die' "$SAN" || die "99-sanitize.sh must fail when staging is still present"
# shellcheck disable=SC2016
rm_line=$(grep -nF 'rm -rf "$BUILD_STAGE"' "$SAN" | head -1 | cut -d: -f1)
scan_line=$(grep -n 'scan-image-secrets failed' "$SAN" | head -1 | cut -d: -f1)
[[ -n $rm_line && -n $scan_line && $rm_line -lt $scan_line ]] || die "staging must be removed before the secret scan"

# The secret scan itself refuses a leftover staging dir (defence in depth behind 99-sanitize).
SCANNER="$REPO_ROOT/scripts/productization/scan-image-secrets.sh"
scan_root=$(mktemp -d); trap 'rm -rf "$scan_root"' EXIT
bash "$SCANNER" "$scan_root" >/dev/null 2>&1 || die "scan-image-secrets must pass an empty root"
mkdir -p "$scan_root$STAGE"
out=$(bash "$SCANNER" "$scan_root" 2>&1) && die "scan-image-secrets must refuse a leftover $STAGE"
printf '%s\n' "$out" | grep -q 'build staging' || die "scan failure must name the build staging dir: $out"

# Layout gate (W4 exit): the containerd image store sits on the Docker volume, which grows with the disk, so
# after preload that volume must hold a second image set (W4-U keep-previous); / and /var keep 2G each.
# (Before W4 exit the store was on the fixed /var: 0.7G spare on a Community build.)
PRE="$SCRIPTS/03-preload-images.sh"
# shellcheck disable=SC2016  # literal source text
grep -qF 'store_b=$(du -sxB1 "$STORE"' "$PRE" || die "03-preload-images.sh must measure the containerd store"
grep -q '^  STORE=/var/lib/docker/containerd-store$' "$PRE" || die "03-preload-images.sh must measure the store on the Docker volume"
grep -qF '(( docker_free_b >= store_b + 2 * GIB ))' "$PRE" || die "03-preload-images.sh must gate Docker volume free >= store + 2G"
grep -qF '(( var_free_b >= 2 * GIB ))' "$PRE" || die "03-preload-images.sh must gate /var free >= 2G"
grep -qF '(( root_free_b >= 2 * GIB ))' "$PRE" || die "03-preload-images.sh must gate / free >= 2G"
grep -qF '[[ ! -e /var/lib/containerd ]] || die' "$PRE" || die "03-preload-images.sh must refuse a store left on /var"

printf 'test_packer_provision_uploads: OK\n'
