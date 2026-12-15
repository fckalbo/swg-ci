#!/usr/bin/env bash
# W4-HW-d P2: oscap exceptions match exact rule ids only (no substring).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
GATE="$REPO_ROOT/packaging/image/scripts/check-cis-oscap.sh"
ME=test_w4hwd_oscap_exact_id
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/oscap-exact.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# Exception only for 1.1.2 — a FAIL of 1.1.20 must still fail the gate.
cat >"$tmp/exceptions.txt" <<'EOF'
1.1.2	/tmp separated	LVM layout	platform
EOF

cat >"$tmp/arf.xml" <<'EOF'
<?xml version="1.0"?>
<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1">
  <arf:report>
    <rule-result idref="xccdf_org.ssgproject.content_rule_partition_for_var_1_1_20" result="fail"/>
    <rule-result idref="xccdf_org.ssgproject.content_rule_fixture_pass" result="pass"/>
  </arf:report>
</arf:asset-report-collection>
EOF

# Also embed a bare id style if the gate extracts trailing N.N.N
cat >"$tmp/arf-bare.xml" <<'EOF'
<?xml version="1.0"?>
<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1">
  <arf:report>
    <rule-result idref="1.1.20" result="fail"/>
  </arf:report>
</arf:asset-report-collection>
EOF

if "$GATE" --evaluate-arf "$tmp/arf-bare.xml" --exceptions "$tmp/exceptions.txt" 2>/dev/null; then
  die "exception id 1.1.2 must NOT hide FAIL of 1.1.20 (substring match is forbidden)"
fi
pass "1.1.2 exception does not swallow 1.1.20"

# Exact match still works.
cat >"$tmp/arf-exact.xml" <<'EOF'
<?xml version="1.0"?>
<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1">
  <arf:report>
    <rule-result idref="1.1.2" result="fail"/>
  </arf:report>
</arf:asset-report-collection>
EOF
"$GATE" --evaluate-arf "$tmp/arf-exact.xml" --exceptions "$tmp/exceptions.txt" || \
  die "exact id 1.1.2 exception must still cover FAIL of 1.1.2"
pass "exact id match still covers"

# The report names each excepted rule's reason, compensating control and owner (auditor-facing).
out=$("$GATE" --evaluate-arf "$tmp/arf-exact.xml" --exceptions "$tmp/exceptions.txt" 2>&1) || die "exact id run failed"
printf '%s\n' "$out" | grep -q 'excepted 1.1.2: /tmp separated | control: LVM layout | owner: platform' \
  || die "report must show reason, control and owner for each excepted rule"
pass "excepted rules are reported with control and owner"

# A reason-only exception (no compensating control, no owner) is refused, never filled with defaults.
printf '1.1.2 /tmp separated\n' >"$tmp/exceptions-reason-only.txt"
if "$GATE" --evaluate-arf "$tmp/arf-exact.xml" --exceptions "$tmp/exceptions-reason-only.txt" 2>/dev/null; then
  die "a reason-only exception must be refused (compensating control and owner are required)"
fi
printf '1.1.2\t/tmp separated\n' >"$tmp/exceptions-reason-tab.txt"
if "$GATE" --evaluate-arf "$tmp/arf-exact.xml" --exceptions "$tmp/exceptions-reason-tab.txt" 2>/dev/null; then
  die "a tab-separated reason-only exception must be refused too"
fi
pass "reason-only exceptions are refused"

echo "$ME: OK"
