#!/usr/bin/env bash
# W1-D + W1-H: run the real Packer template with a stub QEMU (no VM boots, no image is built).
#
# The stub logs QEMU's argv and answers Packer's VNC connection with a tiny RFB listener that
# records the keys Packer types, so this test sees the boot command exactly as Packer rendered
# it (the {{ .HTTPIP }} / {{ .HTTPPort }} values included). It asserts:
#   - Packer's HTTP seed server listens on 127.0.0.1 only and serves the seed;
#   - QEMU gets one user-mode -netdev with the SSH forward on 127.0.0.1, and -vnc on 127.0.0.1;
#   - every seed URL Packer typed is http://<user-net host>:<HTTP port>/ (never the guest's own
#     loopback), which is what the W1 proof build got wrong (http://127.0.0.1:8841/).
#
# Needs packer and the installed qemu plugin (never downloaded here); fails without them.
# Run: /home/odinzero/vm-work/team/bin/capped -m 4G -- bash tests/productization/image/test_packer_boot_stub_qemu.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PKR="$ROOT/packaging/image/packer.pkr.hcl"
STUB_VNC="$ROOT/tests/productization/image/fixtures/stub_qemu_vnc.py"
TYPE_TIMEOUT_SEC=${TYPE_TIMEOUT_SEC:-180}
fail=0
pass() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }
die() { printf 'FAIL: %s\n' "$*"; echo "RESULT: FAIL"; exit 1; }

PACKER=${PACKER_BIN:-$(command -v packer || true)}
[[ -n $PACKER ]] || { [[ -x $HOME/.local/bin/packer ]] && PACKER=$HOME/.local/bin/packer; }
[[ -n $PACKER && -x $PACKER ]] || die "packer not found (PATH, \$PACKER_BIN or ~/.local/bin); this test cannot verify the boot command without it"
"$PACKER" plugins installed 2>/dev/null | grep -q 'github.com/hashicorp/qemu/packer-plugin-qemu' \
  || die "packer qemu plugin not installed (packer init is not run here: no downloads)"
for c in python3 qemu-img ss curl setsid; do command -v "$c" >/dev/null 2>&1 || die "$c required"; done

work=$(mktemp -d)
pgid=""
cleanup() {
  if [[ -n $pgid ]] && kill -0 -- "-$pgid" 2>/dev/null; then
    kill -TERM -- "-$pgid" 2>/dev/null || true
    for _ in $(seq 1 20); do kill -0 -- "-$pgid" 2>/dev/null || break; sleep 1; done
    kill -KILL -- "-$pgid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# Scratch tree with the template's relative paths. The http dir gets the real seed files only
# (never a bootstrap key); provisioner scripts are placeholders (nothing gets that far).
tree="$work/tree"
mkdir -p "$tree/packaging/image/http" "$tree/packaging/image/scripts" "$work/bin" "$work/payload" "$work/images"
cp "$ROOT/packaging/image/http/user-data" "$ROOT/packaging/image/http/meta-data" "$tree/packaging/image/http/"
grep -oE '"packaging/image/scripts/[^"]+"' "$PKR" | tr -d '"' | sort -u | while read -r s; do
  printf '#!/bin/sh\nexit 0\n' >"$tree/$s"
done
: >"$work/fake.iso"; : >"$work/source.tar.zst"; : >"$work/OVMF_CODE.fd"; : >"$work/OVMF_VARS.fd"

argv_log="$work/qemu-argv.txt"
typed_log="$work/typed.txt"
: >"$typed_log"
cat >"$work/bin/qemu-system-x86_64" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case "\${1:-}" in -version|--version) echo "QEMU emulator version 8.2.2 (stub)"; exit 0 ;; esac
printf '%s\n' "\$@" >"$argv_log"
vnc="" prev=""
for a in "\$@"; do [[ \$prev == -vnc ]] && vnc=\$a; prev=\$a; done
[[ -n \$vnc ]] || { echo "stub qemu: no -vnc" >&2; exit 1; }
disp=\${vnc##*:}; disp=\${disp%%,*}
exec python3 -I "$STUB_VNC" "\${vnc%%:*}" "\$((5900 + disp))" "$typed_log"
EOF
chmod +x "$work/bin/qemu-system-x86_64"

# The real template; only the QEMU binary and the boot wait change. boot_command is untouched.
sed -E -e "s#^(\s*)accelerator(\s*)=.*#&\n\1qemu_binary = \"$work/bin/qemu-system-x86_64\"#" \
  -e 's#^(\s*boot_wait\s*=\s*)"[^"]*"#\1"1s"#' "$PKR" >"$tree/packaging/image/packer.pkr.hcl"
grep -q "qemu_binary = \"$work/bin/qemu-system-x86_64\"" "$tree/packaging/image/packer.pkr.hcl" || die "could not point the template at the stub QEMU"
diff <(sed -n '/boot_command = \[/,/^\s*\]/p' "$PKR") \
  <(sed -n '/boot_command = \[/,/^\s*\]/p' "$tree/packaging/image/packer.pkr.hcl") >/dev/null \
  || die "scratch template changed the boot command"

out="$work/packer-out.txt"
(
  cd "$tree"
  export CHECKPOINT_DISABLE=1 PACKER_CACHE_DIR="$work/cache" PACKER_LOG=1 PACKER_LOG_PATH="$work/packer.log"
  exec setsid "$PACKER" build -color=false -force \
    -var "ubuntu_iso_url=file://$work/fake.iso" -var "ubuntu_iso_checksum=none" \
    -var "disk_size=64M" -var "vm_memory_mb=256" \
    -var "serial_log_path=$work/serial.log" -var "packer_output_directory=$work/out" \
    -var "efi_firmware_code=$work/OVMF_CODE.fd" -var "efi_firmware_vars=$work/OVMF_VARS.fd" \
    -var "amastan_source_archive=$work/source.tar.zst" \
    -var "amastan_payload_dir=$work/payload" -var "amastan_image_bundle_dir=$work/images" \
    packaging/image/packer.pkr.hcl
) >"$out" 2>&1 &
pgid=$!

# Wait until Packer has typed the whole boot command (it ends with "boot<enter>").
deadline=$((SECONDS + TYPE_TIMEOUT_SEC))
until grep -q '^boot<enter>$' "$typed_log"; do
  if ! kill -0 "$pgid" 2>/dev/null; then sed 's/^/  packer: /' "$out" | tail -20; die "packer exited before typing the boot command"; fi
  (( SECONDS < deadline )) || { sed 's/^/  packer: /' "$out" | tail -20; die "boot command not typed within ${TYPE_TIMEOUT_SEC}s"; }
  sleep 1
done
pass "packer typed the boot command into the stub VNC console"

port=$(sed -nE 's/.*Starting HTTP server on port ([0-9]+).*/\1/p' "$out" | head -1)
[[ $port =~ ^[0-9]+$ ]] || die "no 'Starting HTTP server on port' line in packer output"
listen=$(ss -ltnH "sport = :$port" | awk '{print $4}')
printf '  listeners on :%s: %s\n' "$port" "$(echo $listen)"
[[ -n $listen ]] && ! grep -qvE '^127\.0\.0\.1:' <<<"$listen" \
  && pass "HTTP seed server on 127.0.0.1:$port only" || bad "HTTP seed server not loopback-only: $listen"
curl -fsS "http://127.0.0.1:$port/meta-data" -o /dev/null && pass "seed server serves meta-data on 127.0.0.1:$port" || bad "seed server did not serve meta-data"

mapfile -t argv <"$argv_log"
netdevs=() vncs=()
for ((i = 0; i < ${#argv[@]} - 1; i++)); do
  [[ ${argv[i]} == -netdev ]] && netdevs+=("${argv[i + 1]}")
  [[ ${argv[i]} == -vnc ]] && vncs+=("${argv[i + 1]}")
done
[[ ${#netdevs[@]} -eq 1 ]] && pass "one -netdev: ${netdevs[0]}" || bad "expected one -netdev, got ${#netdevs[@]}: ${netdevs[*]}"
nd=${netdevs[0]:-}
[[ $nd == user,* ]] || bad "-netdev is not user-mode networking: $nd"
[[ $nd =~ (^|,)hostfwd=tcp:127\.0\.0\.1:[0-9]+-:22(,|$) ]] && pass "SSH forward on 127.0.0.1" || bad "SSH forward not on 127.0.0.1: $nd"
[[ ${#vncs[@]} -eq 1 && ${vncs[0]} == 127.0.0.1:* ]] && pass "-vnc ${vncs[0]}" || bad "VNC not on 127.0.0.1: ${vncs[*]}"
grep -qx -- 'virtio-net,netdev=user.0' "$argv_log" && pass "-device virtio-net,netdev=user.0 kept" || bad "default virtio-net device missing"

# The host as the guest sees it: host= of the -netdev, else .2 of net=, else QEMU's 10.0.2.2.
guest_host=$(python3 -I -c '
import ipaddress, sys
o = dict(x.split("=", 1) for x in sys.argv[1].split(",")[1:] if "=" in x)
print(o["host"] if "host" in o else ipaddress.ip_network(o["net"], strict=False)[2] if "net" in o else "10.0.2.2")
' "$nd")
printf '  guest view of the host: %s\n' "$guest_host"
printf '  typed: %s\n' "$(grep -m1 '^c\?linux ' "$typed_log" | cut -c1-200)"

want="http://$guest_host:$port/"
seeds=$(grep -oE '(ds=nocloud-net\\?;s=|amastan\.seed=)[^ ]+' "$typed_log" || true)
[[ -n $seeds ]] || bad "no seed URL in the typed boot command"
grep -qF "ds=nocloud-net\\;s=$want" "$typed_log" && pass "typed ds=nocloud-net\\;s=$want" || bad "typed nocloud seed is not $want"
grep -qF "amastan.seed=$want" "$typed_log" && pass "typed amastan.seed=$want" || bad "typed amastan.seed is not $want"
while read -r s; do
  [[ -z $s ]] && continue
  u=${s#*=}; u=${u#*s=}
  [[ $u == "$want" ]] || bad "typed seed URL $u is not $want"
  [[ $u =~ ^http://(127\.|localhost[:/]) ]] && bad "typed seed URL $u points at the guest's own loopback"
done <<<"$seeds"

if [[ $fail -ne 0 ]]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: PASS"
