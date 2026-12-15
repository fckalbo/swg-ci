#!/usr/bin/env bash
# F-072: every GitHub Actions `uses:` ref must be a 40-char commit SHA (or image digest).
# Floating tags (@v4, @stable, @main) fail the check.
set -euo pipefail

die() { printf 'check-workflow-action-pins: %s\n' "$*" >&2; exit 1; }
log() { printf 'check-workflow-action-pins: %s\n' "$*" >&2; }

WF_DIR=""

usage() {
  cat <<'EOF'
Usage: check-workflow-action-pins.sh --workflows-dir DIR

Scans *.yml / *.yaml for `uses:` lines. Accepts:
  owner/name@<40-hex-sha>
  docker://image@sha256:<64-hex>
Rejects floating tags (@v1, @v4.1.1, @stable, @main, …).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workflows-dir) shift; WF_DIR=${1:?}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $WF_DIR ]] || die "--workflows-dir is required"
[[ -d $WF_DIR ]] || die "workflows dir not found: $WF_DIR"

bad=0
checked=0
sha_re='^[0-9a-fA-F]{40}$'
digest_re='^sha256:[0-9a-fA-F]{64}$'

while IFS= read -r -d '' file; do
  # Strip comments after # for the uses line value, keep line numbers.
  while IFS= read -r line; do
    raw=$line
    # "12:      - uses: actions/checkout@…"
    num=${raw%%:*}
    rest=${raw#*:}
    # Drop leading spaces, optional YAML list dash, then spaces again.
    rest=${rest#"${rest%%[![:space:]]*}"}
    if [[ $rest == -* ]]; then
      rest=${rest#-}
      rest=${rest#"${rest%%[![:space:]]*}"}
    fi
    [[ $rest == uses:* ]] || continue
    val=${rest#uses:}
    val=${val#"${val%%[![:space:]]*}"}
    # Drop trailing comment
    val=${val%%#*}
    val=${val%"${val##*[![:space:]]}"}
    [[ -n $val ]] || continue
    checked=$((checked + 1))
    ref=${val##*@}
    if [[ $val == docker://* ]]; then
      if [[ $ref =~ $digest_re ]]; then
        continue
      fi
      log "FLOATING $file:$num uses: $val (docker refs need @sha256:…)"
      bad=1
      continue
    fi
    if [[ $ref =~ $sha_re ]]; then
      continue
    fi
    log "FLOATING $file:$num uses: $val (want owner/name@<40-hex-sha>)"
    bad=1
  done < <(grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:' "$file" || true)
done < <(find "$WF_DIR" -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | sort -z)

[[ $checked -gt 0 ]] || die "no uses: lines found under $WF_DIR"
if [[ $bad -ne 0 ]]; then
  die "one or more workflow actions are not commit-SHA pinned (see FLOATING above)"
fi
log "OK $checked action pin(s) under $WF_DIR"
