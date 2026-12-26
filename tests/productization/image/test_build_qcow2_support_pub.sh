#!/usr/bin/env bash
# build-qcow2.sh support-access ("breakglass") verify key (FINDING SUPPORT-KEY-NOT-REQUIRED, CTO plan):
#  - Community customer images carry only config/release/support-access-ed25519.pub (the founder's
#    support-access public key), committed and unmodified; without it the build fails;
#  - --breakglass-pub / IMAGE_BREAKGLASS_PUBKEY_FILE only with --proof-build (required there) or --dev;
#  - never a private key, never a non-Ed25519 key, never an empty or unparseable file;
#  - the chosen key is staged as the payload's vendor_breakglass_ed25519.pub (guest installs
#    /etc/amastan/breakglass/vendor_breakglass_ed25519.pub);
#  - Lite is unchanged (CTO ruling, FINDING LITE-SUPPORT-KEY-ANY-FILE stays open): a Lite release build
#    still needs IMAGE_BREAKGLASS_PUBKEY_FILE, takes any readable file and never the committed key.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"
die() { printf 'test_build_qcow2_support_pub: %s\n' "$*" >&2; exit 1; }
fn() { sed -n "/^$1() {\$/,/^}\$/p" "$SRC"; }
command -v openssl >/dev/null 2>&1 || die "openssl required"

# The build's own code: die/log, the key functions (absent before the fix), the top-level key check
# (from the BG_PUB_FILE assignment to the GRUB line) and the payload staging block.
build_die=$(grep -E '^die\(\) \{' "$SRC"); build_log=$(grep -E '^log\(\) \{' "$SRC")
resolve=$(fn resolve_support_pub); validate=$(fn validate_support_pub)
check=$(sed -n '/^BG_PUB_FILE="${IMAGE_BREAKGLASS_PUBKEY_FILE:-${BG_PUB_FILE:-}}"$/,/^GRUB_PBKDF2_FILE=/p' "$SRC" | sed '$d')
stage=$(sed -n '/^  if \[\[ -n $BG_PUB_FILE && -r $BG_PUB_FILE && $BG_PUB_FILE != \/dev\/null \]\]; then$/,/^  fi$/p' "$SRC")
[[ -n $build_die && -n $build_log && -n $check && -n $stage ]] || die "build-qcow2.sh key check or staging block not found"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/support-pub.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
# Throwaway keys only (never a real key in the repo or the test).
ed_pub() { openssl genpkey -algorithm ed25519 -out "$1.key" 2>/dev/null && openssl pkey -in "$1.key" -pubout -out "$1" 2>/dev/null; }
ed_pub "$tmp/test.pub"; ed_pub "$tmp/founder.pub"; ed_pub "$tmp/other.pub"
openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/ec.key" 2>/dev/null
openssl ec -in "$tmp/ec.key" -pubout -out "$tmp/ec.pub" 2>/dev/null
: >"$tmp/empty.pub"
printf -- '-----BEGIN PUBLIC KEY-----\nbm90IGEga2V5\n-----END PUBLIC KEY-----\n' >"$tmp/garbage.pub"
cat "$tmp/test.pub" "$tmp/test.pub.key" >"$tmp/with-private.pub"
cat "$tmp/test.pub" "$tmp/other.pub" >"$tmp/two.pub"

COMMITTED_REL=config/release/support-access-ed25519.pub
gitq() { git -C "$1" -c user.name=t -c user.email=t@t.invalid -c commit.gpgsign=false "${@:2}" >/dev/null 2>&1; }
mkrepo() { # mkrepo DIR KEYFILE: a fixture repo with KEYFILE committed as the support-access key
  mkdir -p "$1/config/release"; cp "$2" "$1/$COMMITTED_REL"
  gitq "$1" init -q && gitq "$1" add "$COMMITTED_REL" && gitq "$1" commit -q -m key || die "git fixture repo $1 failed"
}
mkrepo "$tmp/repo" "$tmp/founder.pub"
mkdir -p "$tmp/norepo"

# run REPO EDITION DEV PROOF PRINT FLAG ENV: runs the build's key check then its staging block;
# stdout+stderr in $out, exit status returned; the staged file is $tmp/payload/vendor_breakglass_ed25519.pub.
{
  printf '%s\n' 'set -euo pipefail' "$build_die" "$build_log"
  printf '%s\n' 'REPO_ROOT=$1 EDITION=$2 DEV_BUILD=$3 PROOF_BUILD=$4 PRINT_ONLY=$5 BG_PUB_FILE=$6 SSH_POLICY=breakglass'
  printf '%s\n' 'if [[ -n $7 ]]; then export IMAGE_BREAKGLASS_PUBKEY_FILE=$7; else unset IMAGE_BREAKGLASS_PUBKEY_FILE; fi'
  printf '%s\n' 'SUPPORT_PUB_COMMITTED="$REPO_ROOT/config/release/support-access-ed25519.pub"'
  printf '%s\n' "$validate" "$resolve" "$check"
  printf '%s\n' 'payload=$8; rm -rf "$payload"; mkdir -p "$payload"' "$stage"
} >"$tmp/harness.sh"
P="$tmp/payload"; STAGED="$P/vendor_breakglass_ed25519.pub"
run() { out=$(bash "$tmp/harness.sh" "$@" "$P" 2>&1); }
must_die() { # must_die NEEDLE ARGS...
  local needle=$1; shift
  if run "$@"; then die "expected refusal ($needle) for [$*], got: $out"; fi
  [[ $out == *"$needle"* ]] || die "refusal message mismatch for [$*] (want: $needle): $out"
}
must_stage() { # must_stage KEYFILE ARGS...: the build passes and stages exactly KEYFILE's bytes
  local want=$1; shift
  run "$@" || die "expected a pass for [$*], got: $out"
  cmp -s "$want" "$STAGED" || die "staged key is not $want for [$*]"
  [[ $(stat -c %a "$STAGED") == 644 ]] || die "staged key must be 0644 for [$*]"
}
must_stage_empty() { # must_stage_empty ARGS...: passes, stages the empty file (the guest's dev placeholder)
  run "$@" || die "expected a pass for [$*], got: $out"
  [[ -f $STAGED && ! -s $STAGED ]] || die "expected the empty staged key for [$*]"
}

# ---- Lite: byte-for-byte today's behaviour (these pass before and after the fix) ----
LITE_DIE='build-qcow2: set IMAGE_BREAKGLASS_PUBKEY_FILE for release builds (or use --dev)'
for repo in "$tmp/norepo" "$tmp/repo"; do # the committed key is never used for Lite
  if run "$repo" lite 0 0 0 "" ""; then die "a Lite release build without IMAGE_BREAKGLASS_PUBKEY_FILE must die"; fi
  [[ $out == "$LITE_DIE" ]] || die "Lite refusal must be exactly today's message, got: $out"
  if run "$repo" lite 0 1 0 "" ""; then die "a Lite proof build without a key must die"; fi
  [[ $out == "$LITE_DIE" ]] || die "Lite proof refusal must be exactly today's message, got: $out"
  if run "$repo" lite 0 0 0 "$tmp/absent.pub" ""; then die "a Lite build with an unreadable key must die"; fi
  [[ $out == "$LITE_DIE" ]] || die "Lite unreadable-key refusal must be exactly today's message, got: $out"
  for f in "$tmp/test.pub" "$tmp/ec.pub" "$tmp/garbage.pub" "$tmp/with-private.pub"; do # any readable file
    must_stage "$f" "$repo" lite 0 0 0 "" "$f"
    must_stage "$f" "$repo" lite 0 0 0 "$f" ""
    must_stage "$f" "$repo" lite 0 1 0 "$f" ""
  done
  must_stage "$tmp/other.pub" "$repo" lite 0 0 0 "$tmp/test.pub" "$tmp/other.pub" # env wins over the flag
  must_stage_empty "$repo" lite 1 0 0 "" ""
  must_stage "$tmp/test.pub" "$repo" lite 1 0 0 "$tmp/test.pub" ""
done

# ---- Community customer images: the committed key only ----
must_die "config/release/support-access-ed25519.pub" "$tmp/norepo" community 0 0 0 "" ""
must_stage "$tmp/repo/$COMMITTED_REL" "$tmp/repo" community 0 0 0 "" ""
cmp -s "$tmp/founder.pub" "$STAGED" || die "a Community customer image must carry the committed key's bytes"
must_die "accepted only with --proof-build or --dev" "$tmp/repo" community 0 0 0 "$tmp/test.pub" ""
must_die "accepted only with --proof-build or --dev" "$tmp/repo" community 0 0 0 "" "$tmp/test.pub"
must_die "accepted only with --proof-build or --dev" "$tmp/norepo" community 0 0 0 "$tmp/test.pub" ""
must_die "accepted only with --proof-build or --dev" "$tmp/repo" community 0 0 0 "$tmp/founder.pub" ""
# ...and only as committed: a working-tree edit or an untracked key is refused.
cp "$tmp/test.pub" "$tmp/repo/$COMMITTED_REL"
must_die "must be committed and unmodified" "$tmp/repo" community 0 0 0 "" ""
gitq "$tmp/repo" checkout -q -- "$COMMITTED_REL"
mkdir -p "$tmp/untracked/config/release"; gitq "$tmp/untracked" init -q
cp "$tmp/test.pub" "$tmp/untracked/$COMMITTED_REL"
must_die "must be committed and unmodified" "$tmp/untracked" community 0 0 0 "" ""

# ---- Key checks: on a named key (proof) and on a committed one (customer) ----
for bad in with-private:"PRIVATE key" ec:"not an Ed25519" empty:"is empty" garbage:"does not parse" \
  two:"exactly one PEM PUBLIC KEY block"; do
  name=${bad%%:*} needle=${bad#*:}
  must_die "$needle" "$tmp/repo" community 0 1 0 "$tmp/$name.pub" ""
  mkrepo "$tmp/bad-$name" "$tmp/$name.pub"
  must_die "$needle" "$tmp/bad-$name" community 0 0 0 "" ""
done
must_die "PRIVATE key" "$tmp/repo" community 0 1 0 "$tmp/test.pub.key" ""
must_die "not readable" "$tmp/repo" community 0 1 0 "$tmp/absent.pub" ""
must_die "not an Ed25519" "$tmp/repo" community 1 0 0 "$tmp/ec.pub" ""

# ---- Proof builds: the named test key, required ----
must_die "--proof-build needs --breakglass-pub" "$tmp/repo" community 0 1 0 "" ""
must_die "--proof-build needs --breakglass-pub" "$tmp/norepo" community 0 1 0 "" ""
must_stage "$tmp/test.pub" "$tmp/repo" community 0 1 0 "$tmp/test.pub" ""
must_stage "$tmp/test.pub" "$tmp/norepo" community 0 1 0 "" "$tmp/test.pub"

# ---- Development builds (Community and editionless): a named key, the committed one, or the empty file ----
for ed in community ""; do
  must_stage "$tmp/test.pub" "$tmp/norepo" "$ed" 1 0 0 "$tmp/test.pub" ""
  must_stage "$tmp/test.pub" "$tmp/repo" "$ed" 1 0 0 "" "$tmp/test.pub"
  must_stage_empty "$tmp/norepo" "$ed" 1 0 0 "" ""
  must_stage "$tmp/founder.pub" "$tmp/repo" "$ed" 1 0 0 "" ""
  must_stage "$tmp/test.pub" "$tmp/untracked" "$ed" 1 0 0 "" "" # --dev may use an uncommitted key
done

# ---- --print (packer validate only, no image): may go without a key, as for the release key ----
must_stage_empty "$tmp/norepo" community 0 0 1 "" ""
must_die "accepted only with --proof-build or --dev" "$tmp/norepo" community 0 0 1 "$tmp/test.pub" ""

# ---- Build wiring ----
grep -q '^SUPPORT_PUB_COMMITTED="$REPO_ROOT/config/release/support-access-ed25519.pub"$' "$SRC" \
  || die "SUPPORT_PUB_COMMITTED must name config/release/support-access-ed25519.pub"
grep -q -- '--breakglass-pub) shift; BG_PUB_FILE=' "$SRC" || die "--breakglass-pub flag not parsed"
c=$(grep -n '^BG_PUB_FILE="${IMAGE_BREAKGLASS_PUBKEY_FILE:-${BG_PUB_FILE:-}}"$' "$SRC" | cut -d: -f1)
s=$(grep -n '^stage_amastan_payload$' "$SRC" | cut -d: -f1)
[[ -n $c && -n $s && $c -lt $s ]] || die "the support-access key must be resolved before stage_amastan_payload"

echo "test_build_qcow2_support_pub: OK"
