#!/usr/bin/env bash
# W4-OS-CIS: OpenSCAP assessment gate — pin by sha256, --network none, exceptions, fixture logic.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_w4_os_cis_gate
GATE="$REPO_ROOT/packaging/image/scripts/check-cis-oscap.sh"
PIN="$REPO_ROOT/packaging/image/cis-oscap.pin"
EXCEPTIONS="$REPO_ROOT/packaging/image/cis-oscap-exceptions.txt"
FIX="$REPO_ROOT/tests/productization/image/fixtures/cis-oscap"

die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -x $GATE ]] || die "missing executable $GATE"
[[ -f $PIN ]] || die "missing $PIN (content/image digest pin)"
[[ -f $EXCEPTIONS ]] || die "missing $EXCEPTIONS"

# Pin file must name a sha256 and a profile.
grep -qE '^CONTENT_SHA256=[0-9a-f]{64}$' "$PIN" || die "CONTENT_SHA256 missing or not 64 hex in $PIN"
grep -qE '^PROFILE=' "$PIN" || die "PROFILE missing in $PIN"
grep -q 'cis_level1_server' "$PIN" || die "pin must name cis_level1_server profile"
grep -qE '^BENCHMARK_VERSION=' "$PIN" || die "BENCHMARK_VERSION missing in $PIN"
pass "pin file has sha256, profile, benchmark version"

# Exceptions format: id, reason, compensating control, owner (tab-separated after id).
"$GATE" --validate-exceptions "$EXCEPTIONS" || die "exceptions validation failed"
pass "exceptions list validates"

# Gate must refuse when content digest mismatches (fixture).
if "$GATE" --verify-content --content "$FIX/wrong-digest.xml" --pin "$PIN" 2>/dev/null; then
  die "gate must FAIL when content sha256 does not match the pin"
fi
pass "mismatched content sha256 fails closed"

# Gate logic on fixture ARF: unexplained FAIL fails; excepted FAIL is OK.
if "$GATE" --evaluate-arf "$FIX/arf-unexplained-fail.xml" --exceptions "$EXCEPTIONS" 2>/dev/null; then
  die "unexplained FAIL in ARF must fail the gate"
fi
pass "unexplained FAIL fails the gate"

"$GATE" --evaluate-arf "$FIX/arf-excepted-fail.xml" --exceptions "$EXCEPTIONS" || \
  die "FAIL covered by exceptions must pass the gate"
pass "excepted FAIL passes the gate"

# Dry-run / help must mention --network none (build host runs oscap offline).
help_out=$("$GATE" --help 2>&1 || true)
echo "$help_out" | grep -qi 'network none' || die "help must document --network none"
pass "help documents --network none"

echo "$ME: OK"
