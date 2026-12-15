#!/usr/bin/env bash
# W4-OS-CIS assessment gate: OpenSCAP + pinned ComplianceAsCode content.
# Modes:
#   --validate-exceptions [FILE]
#   --verify-content --content FILE --pin FILE
#   --evaluate-arf FILE --exceptions FILE
#   --run-oscap --rootfs DIR [--pin FILE] [--exceptions FILE]  # docker --network none
#   --help
# A new unexplained FAIL fails the build. Live oscap needs a real OSCAP_IMAGE digest.
set -euo pipefail

ME=check-cis-oscap
die() { printf '%s: %s\n' "$ME" "$*" >&2; exit 1; }

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEFAULT_EXCEPTIONS=$(cd "$SCRIPT_DIR/.." && pwd)/cis-oscap-exceptions.txt
DEFAULT_PIN=$(cd "$SCRIPT_DIR/.." && pwd)/cis-oscap.pin

MODE=
EXCEPTIONS=
PIN=
CONTENT=
ARF=
ROOTFS=

usage() {
  cat <<'EOF'
check-cis-oscap.sh — W4-OS-CIS OpenSCAP assessment gate

  --validate-exceptions [FILE]
  --verify-content --content FILE --pin FILE
  --evaluate-arf FILE --exceptions FILE
  --run-oscap --rootfs DIR [--pin FILE] [--exceptions FILE]
      Runs oscap in a digest-pinned container with --network none.
  --help

Live assessment artefacts: ARF/XML + HTML beside the image build; summary =
pass / fail / not-applicable / excepted. Never claim CIS certified.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --validate-exceptions)
      MODE=validate
      if [[ -n ${2:-} && ${2:0:1} != - ]]; then EXCEPTIONS=$2; shift 2; else shift; fi
      ;;
    --verify-content)
      MODE=verify-content
      shift
      ;;
    --evaluate-arf)
      MODE=evaluate-arf
      ARF=${2:-}
      shift 2
      ;;
    --run-oscap)
      MODE=run-oscap
      shift
      ;;
    --content) CONTENT=${2:-}; shift 2 ;;
    --pin) PIN=${2:-}; shift 2 ;;
    --exceptions) EXCEPTIONS=${2:-}; shift 2 ;;
    --rootfs) ROOTFS=${2:-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

EXCEPTIONS=${EXCEPTIONS:-$DEFAULT_EXCEPTIONS}
PIN=${PIN:-$DEFAULT_PIN}

declare -A EXCEPTION_REASON=()
declare -A EXCEPTION_COMP=()
declare -A EXCEPTION_OWNER=()
EXCEPTION_IDS=()

parse_exceptions() {
  local line id rest reason comp owner
  EXCEPTION_REASON=(); EXCEPTION_COMP=(); EXCEPTION_OWNER=(); EXCEPTION_IDS=()
  [[ -f $EXCEPTIONS ]] || die "missing exceptions list: $EXCEPTIONS"
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%%#*}
    line=$(printf '%s' "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    [[ -z $line ]] && continue
    # Tab-separated 4 fields. A space-separated legacy line is parsed, and refused below if it lacks control/owner.
    if [[ $line == *$'\t'* ]]; then
      IFS=$'\t' read -r id reason comp owner <<<"$line"
    elif [[ $line =~ ^(AMASTAN-[A-Z0-9-]+|[0-9]+(\.[0-9]+)*|xccdf_[A-Za-z0-9_.-]+)[[:space:]]+(.+)$ ]]; then
      id=${BASH_REMATCH[1]}
      rest=${BASH_REMATCH[3]}
      # Split remaining on tabs if present, else whole rest is reason.
      IFS=$'\t' read -r reason comp owner <<<"$(printf '%s' "$rest" | sed 's/[[:space:]]\{2,\}/\t/g')"
      # No defaults: every exception names its own compensating control and owner (W4-OS-CIS).
      # A reason-only line is refused below ("missing compensating control"), never filled in.
    else
      die "cannot parse exception line: $line"
    fi
    id=$(printf '%s' "$id" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    reason=$(printf '%s' "${reason:-}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    comp=$(printf '%s' "${comp:-}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    owner=$(printf '%s' "${owner:-}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    [[ -n $id && -n $reason ]] || die "exception missing id or reason: $line"
    [[ -n $comp ]] || die "exception $id missing compensating control"
    [[ -n $owner ]] || die "exception $id missing owner"
    if [[ -n ${EXCEPTION_REASON[$id]+x} ]]; then
      die "duplicate exception id: $id"
    fi
    EXCEPTION_REASON[$id]=$reason
    EXCEPTION_COMP[$id]=$comp
    EXCEPTION_OWNER[$id]=$owner
    EXCEPTION_IDS+=("$id")
  done <"$EXCEPTIONS"
  [[ ${#EXCEPTION_IDS[@]} -gt 0 ]] || die "exceptions list has no entries"
}

excepted_id() {
  # Exact rule id match only (W4-HW-d P2). Substring matches hide new FAILs
  # (e.g. exception 1.1.2 must not cover 1.1.20).
  local rule=$1 id
  for id in "${EXCEPTION_IDS[@]}"; do
    if [[ $rule == "$id" ]]; then
      return 0
    fi
  done
  return 1
}

read_pin() {
  local key=$1
  [[ -f $PIN ]] || die "missing pin file: $PIN"
  awk -F= -v k="$key" '$1==k {sub(/^[^=]*=/,""); print; exit}' "$PIN"
}

case $MODE in
  validate)
    parse_exceptions
    printf '%s: OK (%d exceptions)\n' "$ME" "${#EXCEPTION_IDS[@]}"
    exit 0
    ;;
  verify-content)
    [[ -n $CONTENT && -f $CONTENT ]] || die "--verify-content needs --content FILE"
    want=$(read_pin CONTENT_SHA256)
    [[ $want =~ ^[0-9a-f]{64}$ ]] || die "CONTENT_SHA256 in pin is not 64 hex"
    got=$(sha256sum "$CONTENT" | awk '{print $1}')
    if [[ $got != "$want" ]]; then
      die "content sha256 mismatch: got $got want $want"
    fi
    printf '%s: OK content sha256 matches pin\n' "$ME"
    exit 0
    ;;
  evaluate-arf)
    [[ -n $ARF && -f $ARF ]] || die "--evaluate-arf needs an ARF file"
    parse_exceptions
    # Extract rule-result fail/notapplicable idrefs (fixture-friendly, no oscap required).
    mapfile -t FAILS < <(python3 - "$ARF" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
for m in re.finditer(r'idref="([^"]+)"[^>]*result="(fail|notapplicable|notselected)"|result="(fail|notapplicable)"[^>]*idref="([^"]+)"', text):
    rid = m.group(1) or m.group(4)
    res = m.group(2) or m.group(3)
    if res in ("fail", "notapplicable"):
        print(f"{rid}\t{res}")
PY
)
    unexplained=0
    excepted=0
    for row in "${FAILS[@]:-}"; do
      [[ -z $row ]] && continue
      rid=${row%%$'\t'*}
      res=${row#*$'\t'}
      if excepted_id "$rid"; then
        excepted=$((excepted + 1))
        # Auditor-facing: every excepted result shows why, the compensating control and the owner.
        printf '%s: excepted %s: %s | control: %s | owner: %s\n' "$ME" "$rid" \
          "${EXCEPTION_REASON[$rid]}" "${EXCEPTION_COMP[$rid]}" "${EXCEPTION_OWNER[$rid]}"
      else
        printf '%s: unexplained %s: %s\n' "$ME" "$res" "$rid" >&2
        unexplained=$((unexplained + 1))
      fi
    done
    if [[ $unexplained -gt 0 ]]; then
      die "$unexplained unexplained FAIL/notapplicable (excepted=$excepted)"
    fi
    printf '%s: OK arf excepted=%d unexplained=0\n' "$ME" "$excepted"
    exit 0
    ;;
  run-oscap)
    [[ -n $ROOTFS && -d $ROOTFS ]] || die "--run-oscap needs --rootfs DIR"
    parse_exceptions
    image=$(read_pin OSCAP_IMAGE)
    profile=$(read_pin PROFILE)
    content_path=$(read_pin CONTENT_PATH_IN_IMAGE)
    [[ -n $image && -n $profile ]] || die "pin missing OSCAP_IMAGE or PROFILE"
    if [[ $image == *sha256:0000000000000000000000000000000000000000000000000000000000000000* ]]; then
      die "OSCAP_IMAGE pin is still the placeholder digest — set a verified digest before live assess"
    fi
    command -v docker >/dev/null 2>&1 || die "docker required for --run-oscap"
    out=$(mktemp -d)
    trap 'rm -rf "$out"' EXIT
    # --network none: no registry/content fetch at assess time.
    docker run --rm --network none \
      -v "$ROOTFS:/rootfs:ro" \
      -v "$out:/out" \
      "$image" \
      oscap xccdf eval --profile "$profile" \
        --results /out/results.xml \
        --report /out/report.html \
        "$content_path" \
      || true
    [[ -f $out/results.xml ]] || die "oscap produced no results.xml"
    # Re-enter evaluate path
    exec "$0" --evaluate-arf "$out/results.xml" --exceptions "$EXCEPTIONS"
    ;;
  *)
    die "usage: $ME --help"
    ;;
esac
