#!/usr/bin/env bash
# build-qcow2.sh signed-update key (W4-U, founder ruling "Yes, wire it"):
#  - customer images carry only config/release/cosign.pub (the founder's release public key); without it
#    the build fails; --release-pub is refused there;
#  - a proof build needs --release-pub (the QA test key) and marks the image;
#  - never a private key, never the CI stub, exactly one PEM public key that parses;
#  - the chosen key is staged into the payload (guest installs /etc/amastan/release/cosign.pub).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"
INSTALL01="$REPO_ROOT/packaging/image/scripts/01-install-amastan-host.sh"
die() { printf 'test_build_qcow2_release_pub: %s\n' "$*" >&2; exit 1; }
fn() { sed -n "/^$1() {\$/,/^}\$/p" "$SRC"; }
resolve=$(fn resolve_release_pub); validate=$(fn validate_release_pub); stage=$(fn stage_release_pub)
marker=$(fn stage_proof_marker)
[[ -n $resolve && -n $validate && -n $stage && -n $marker ]] || die "build-qcow2.sh functions not found"
command -v openssl >/dev/null 2>&1 || die "openssl required"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/release-pub.XXXXXX"); trap 'rm -rf "$tmp"' EXIT

openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/test.key" 2>/dev/null
openssl ec -in "$tmp/test.key" -pubout -out "$tmp/test.pub" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/founder.key" 2>/dev/null
mkdir -p "$tmp/repo/config/release" "$tmp/norepo"
openssl ec -in "$tmp/founder.key" -pubout -out "$tmp/repo/config/release/cosign.pub" 2>/dev/null
gitq() { git -C "$1" -c user.name=t -c user.email=t@t.invalid -c commit.gpgsign=false "${@:2}" >/dev/null 2>&1; }
gitq "$tmp/repo" init -q && gitq "$tmp/repo" add config/release/cosign.pub && gitq "$tmp/repo" commit -q -m key \
  || die "git init/commit of the fixture repo failed"
cat "$tmp/test.pub" "$tmp/test.pub" >"$tmp/two.pub"
printf -- '-----BEGIN PUBLIC KEY-----\nbm90IGEga2V5\n-----END PUBLIC KEY-----\n' >"$tmp/garbage.pub"
cat "$tmp/test.pub" "$tmp/test.key" >"$tmp/with-private.pub"

# resolve REPO PROOF DEV PRINT FILE -> prints the chosen key path (or "none"); exit != 0 on die
resolve() {
  bash -c "set -euo pipefail; die() { echo \"DIE \$*\" >&2; exit 1; }; log() { echo \"LOG \$*\" >&2; }
    REPO_ROOT='$1' PROOF_BUILD=$2 DEV_BUILD=$3 PRINT_ONLY=$4 RELEASE_PUB_FILE='$5'
    RELEASE_PUB_COMMITTED=\"\$REPO_ROOT/config/release/cosign.pub\"
    RELEASE_PUB_STUB='$REPO_ROOT/tests/fixtures/supply-chain/cosign-stub.pub'
    $validate
    $resolve
    resolve_release_pub; echo \"\${RELEASE_PUB_FILE:-none}\""
}
must_die() { # must_die NEEDLE ARGS...
  local needle=$1 out; shift
  if out=$(resolve "$@" 2>&1); then die "expected refusal ($needle), got: $out"; fi
  [[ $out == *"$needle"* ]] || die "refusal message mismatch (want: $needle): $out"
}

# Customer images: the committed key only.
[[ $(resolve "$tmp/repo" 0 0 0 "" 2>/dev/null) == "$tmp/repo/config/release/cosign.pub" ]] \
  || die "a customer build must use config/release/cosign.pub"
must_die "customer images need the release public key committed at config/release/cosign.pub" "$tmp/norepo" 0 0 0 ""
must_die "accepted only with --proof-build or --dev" "$tmp/repo" 0 0 0 "$tmp/test.pub"
# ...and only as committed: a working-tree edit or an untracked key is refused.
cp "$tmp/test.pub" "$tmp/repo/config/release/cosign.pub"
must_die "must be committed and unmodified" "$tmp/repo" 0 0 0 ""
gitq "$tmp/repo" checkout -q -- config/release/cosign.pub
mkdir -p "$tmp/untracked/config/release"; gitq "$tmp/untracked" init -q
cp "$tmp/test.pub" "$tmp/untracked/config/release/cosign.pub"
must_die "must be committed and unmodified" "$tmp/untracked" 0 0 0 ""
[[ $(resolve "$tmp/untracked" 0 1 0 "" 2>/dev/null) == "$tmp/untracked/config/release/cosign.pub" ]] \
  || die "--dev may use an uncommitted key"
must_die "accepted only with --proof-build or --dev" "$tmp/norepo" 0 0 0 "$tmp/test.pub"

# Proof builds: the QA test key, required.
must_die "--proof-build needs --release-pub" "$tmp/repo" 1 0 0 ""
[[ $(resolve "$tmp/repo" 1 0 0 "$tmp/test.pub" 2>/dev/null) == "$tmp/test.pub" ]] || die "a proof build must use --release-pub"

# Development / print: may go without a key (updates then fail closed on that image).
[[ $(resolve "$tmp/norepo" 0 1 0 "" 2>/dev/null) == none ]] || die "--dev may omit the release key"
[[ $(resolve "$tmp/norepo" 0 0 1 "" 2>/dev/null) == none ]] || die "--print may omit the release key"
[[ $(resolve "$tmp/norepo" 0 1 0 "$tmp/test.pub" 2>/dev/null) == "$tmp/test.pub" ]] || die "--dev may name a key"

# Key checks (also on the committed key path).
must_die "PRIVATE key" "$tmp/repo" 1 0 0 "$tmp/test.key"
must_die "PRIVATE key" "$tmp/repo" 1 0 0 "$tmp/with-private.pub"
must_die "exactly one PEM PUBLIC KEY block" "$tmp/repo" 1 0 0 "$tmp/two.pub"
must_die "does not parse" "$tmp/repo" 1 0 0 "$tmp/garbage.pub"
must_die "not readable" "$tmp/repo" 1 0 0 "$tmp/absent.pub"
must_die "CI stub" "$tmp/repo" 1 0 0 "$REPO_ROOT/tests/fixtures/supply-chain/cosign-stub.pub"
cp "$REPO_ROOT/tests/fixtures/supply-chain/cosign-stub.pub" "$tmp/norepo/stub-copy.pub"
must_die "CI stub" "$tmp/repo" 1 0 0 "$tmp/norepo/stub-copy.pub"
mkdir -p "$tmp/stubrepo/config/release"
cp "$REPO_ROOT/tests/fixtures/supply-chain/cosign-stub.pub" "$tmp/stubrepo/config/release/cosign.pub"
gitq "$tmp/stubrepo" init -q && gitq "$tmp/stubrepo" add config/release/cosign.pub && gitq "$tmp/stubrepo" commit -q -m stub \
  || die "git init/commit of the stub fixture repo failed"
must_die "CI stub" "$tmp/stubrepo" 0 0 0 ""

# Staging: the chosen key lands in the payload, 0644; nothing when there is none.
stage() { # stage PROOF FILE PAYLOAD
  bash -c "set -euo pipefail; die() { echo \"DIE \$*\" >&2; exit 1; }; log() { echo \"LOG \$*\"; }
    REPO_ROOT='$tmp/repo' PROOF_BUILD=$1 RELEASE_PUB_FILE='$2'
    $stage
    $marker
    stage_release_pub '$3'; stage_proof_marker '$3'"
}
mkdir -p "$tmp/p1" "$tmp/p2" "$tmp/p3"
out=$(stage 1 "$tmp/test.pub" "$tmp/p1")
cmp -s "$tmp/test.pub" "$tmp/p1/release-cosign.pub" || die "proof key not staged"
[[ $(stat -c %a "$tmp/p1/release-cosign.pub") == 644 ]] || die "staged key must be 0644"
[[ $out == *"trust the QA test key"* ]] || die "proof staging must warn about the test key: $out"
grep -q 'signed updates trust a QA test key' "$tmp/p1/proof-build" || die "proof marker must name the test update key"
stage 0 "$tmp/repo/config/release/cosign.pub" "$tmp/p2" >/dev/null
cmp -s "$tmp/repo/config/release/cosign.pub" "$tmp/p2/release-cosign.pub" || die "release key not staged"
[[ ! -e $tmp/p2/proof-build ]] || die "customer payload must not carry the proof marker"
: >"$tmp/p3/release-cosign.pub"
stage 0 "" "$tmp/p3" >/dev/null
[[ ! -e $tmp/p3/release-cosign.pub ]] || die "no key: a stale staged key must be removed"

# Build wiring: the flag and env reach resolve_release_pub before the payload is staged.
grep -q -- '--release-pub) shift; RELEASE_PUB_FILE=' "$SRC" || die "--release-pub flag not parsed"
grep -q 'RELEASE_PUB_FILE="${IMAGE_RELEASE_PUBKEY_FILE:-${RELEASE_PUB_FILE:-}}"' "$SRC" || die "IMAGE_RELEASE_PUBKEY_FILE not read"
r=$(grep -n '^resolve_release_pub$' "$SRC" | cut -d: -f1); s=$(grep -n '^stage_amastan_payload$' "$SRC" | cut -d: -f1)
[[ -n $r && -n $s && $r -lt $s ]] || die "resolve_release_pub must run before stage_amastan_payload"
grep -q '^  stage_release_pub "$payload"$' "$SRC" || die "stage_amastan_payload must stage the release key"

# Guest: installs the payload key at the pinned path; release builds without one fail; never a private key.
grep -q 'RELEASE_PUB_DEST=/etc/amastan/release/cosign.pub' "$INSTALL01" || die "guest must install /etc/amastan/release/cosign.pub"
grep -q 'die "release public key missing from the payload' "$INSTALL01" || die "guest release build without a key must fail"
grep -q "die \"release key in the payload holds a PRIVATE key\"" "$INSTALL01" || die "guest must refuse a private key"

echo "test_build_qcow2_release_pub: OK"
