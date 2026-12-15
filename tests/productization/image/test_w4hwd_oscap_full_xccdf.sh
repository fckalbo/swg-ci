#!/usr/bin/env bash
# W4-HW-d r3 P3: cis-exceptions use full XCCDF rule ids; a short CIS id must not match.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
GATE="$REPO_ROOT/packaging/image/scripts/check-cis-oscap.sh"
EXCEPTIONS="$REPO_ROOT/packaging/image/cis-oscap-exceptions.txt"
ME=test_w4hwd_oscap_full_xccdf
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -f $EXCEPTIONS ]] || die "missing $EXCEPTIONS"

# Partition exceptions must be full XCCDF ids, not short 1.1.N.
if grep -E '^1\.1\.[0-9]+[[:space:]]' "$EXCEPTIONS"; then
  die "cis-exceptions still lists short CIS ids (1.1.N); convert to full XCCDF rule ids"
fi
grep -q 'xccdf_org.ssgproject.content_rule_partition_for_tmp' "$EXCEPTIONS" || \
  die "exceptions must include xccdf_org.ssgproject.content_rule_partition_for_tmp"
grep -q 'xccdf_org.ssgproject.content_rule_partition_for_var' "$EXCEPTIONS" || \
  die "exceptions must include partition_for_var"
grep -q 'xccdf_org.ssgproject.content_rule_partition_for_home' "$EXCEPTIONS" || \
  die "exceptions must include partition_for_home"
pass "partition exceptions use full XCCDF ids"

# Short id must not cover a full XCCDF FAIL (exact match only).
tmp=$(mktemp -d "${TMPDIR:-/tmp}/oscap-xccdf.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/exceptions.txt" <<'EOF'
xccdf_org.ssgproject.content_rule_partition_for_tmp	/tmp is LVM	autoinstall LVM	platform
EOF
cat >"$tmp/arf.xml" <<'EOF'
<?xml version="1.0"?>
<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1">
  <arf:report>
    <rule-result idref="xccdf_org.ssgproject.content_rule_partition_for_tmp" result="fail"/>
  </arf:report>
</arf:asset-report-collection>
EOF
"$GATE" --evaluate-arf "$tmp/arf.xml" --exceptions "$tmp/exceptions.txt" || \
  die "full XCCDF exception must cover matching FAIL"
pass "full XCCDF id matches"

# Short id 1.1.2 must NOT match the full XCCDF idref.
cat >"$tmp/exceptions-short.txt" <<'EOF'
1.1.2	/tmp separated	LVM layout	platform
EOF
if "$GATE" --evaluate-arf "$tmp/arf.xml" --exceptions "$tmp/exceptions-short.txt" 2>/dev/null; then
  die "short id 1.1.2 must NOT match full XCCDF idref partition_for_tmp"
fi
pass "short id does not match full XCCDF idref"

# Live exceptions file must not claim layout "not used".
if grep -E 'content_rule_partition_for_' "$EXCEPTIONS" | grep -qi 'not used'; then
  die "partition XCCDF exceptions must not claim layout not used"
fi
pass "partition XCCDF exceptions honest"

echo "$ME: OK"
