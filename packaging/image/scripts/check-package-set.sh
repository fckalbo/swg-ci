#!/usr/bin/env bash
# Fail when a forbidden package is installed in a rootfs (dpkg status).
# Forbidden entries may be exact names or shell globs (e.g. gcc-*, linux-headers-*).
# An entry starting with "!" is an exception: a package matching it is never forbidden
# (used only for required runtime libraries a glob would otherwise catch, e.g. !gcc-*-base).
# Usage:
#   check-package-set.sh --rootfs DIR [--forbidden FILE] [--print-hits]
#   check-package-set.sh --validate-list [FILE]
# --print-hits prints the forbidden installed packages one per line and exits 0 (used by the
# build to purge them); the gate run without it still fails closed on any hit.
set -euo pipefail

ME=check-package-set
die() { printf '%s: %s\n' "$ME" "$*" >&2; exit 1; }

ROOTFS=
FORBIDDEN=
VALIDATE_ONLY=0
PRINT_HITS=0

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEFAULT_FORBIDDEN=$(cd "$SCRIPT_DIR/.." && pwd)/package-forbidden.txt

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rootfs)
      ROOTFS=${2:-}
      shift 2
      ;;
    --forbidden)
      FORBIDDEN=${2:-}
      shift 2
      ;;
    --print-hits)
      PRINT_HITS=1
      shift
      ;;
    --validate-list)
      VALIDATE_ONLY=1
      if [[ -n ${2:-} && ${2:0:1} != - ]]; then
        FORBIDDEN=$2
        shift 2
      else
        shift
      fi
      ;;
    -h|--help)
      printf 'Usage: %s --rootfs DIR [--forbidden FILE]\n' "$ME"
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

FORBIDDEN=${FORBIDDEN:-$DEFAULT_FORBIDDEN}
[[ -f $FORBIDDEN ]] || die "missing forbidden list: $FORBIDDEN"

load_forbidden() {
  local line
  FORBIDDEN_PKGS=()
  EXCEPT_PKGS=()
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%%#*}
    line=$(printf '%s' "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
    [[ -z $line ]] && continue
    if [[ ${line:0:1} == "!" ]]; then
      [[ -n ${line:1} ]] || die "empty exception entry in $FORBIDDEN"
      EXCEPT_PKGS+=("${line:1}")
      continue
    fi
    FORBIDDEN_PKGS+=("$line")
  done <"$FORBIDDEN"
  [[ ${#FORBIDDEN_PKGS[@]} -gt 0 ]] || die "forbidden list is empty: $FORBIDDEN"
}

# True when installed package name matches a forbidden entry (exact or glob).
pkg_is_forbidden() {
  local pkg=$1 bad ok
  for ok in "${EXCEPT_PKGS[@]}"; do
    # shellcheck disable=SC2053  # exception entries are intentional globs (gcc-*-base)
    if [[ $pkg == $ok ]]; then
      return 1
    fi
  done
  for bad in "${FORBIDDEN_PKGS[@]}"; do
    # Unquoted RHS: intentional glob match so gcc-* catches gcc-12 (fail closed).
    # shellcheck disable=SC2053  # forbidden list entries are intentional globs (gcc-*)
    if [[ $pkg == $bad ]]; then
      return 0
    fi
  done
  return 1
}

load_forbidden

if [[ $VALIDATE_ONLY -eq 1 ]]; then
  printf '%s: OK (%d forbidden names, %d exceptions)\n' "$ME" "${#FORBIDDEN_PKGS[@]}" "${#EXCEPT_PKGS[@]}"
  exit 0
fi

[[ -n $ROOTFS ]] || die "usage: $ME --rootfs DIR"
STATUS="$ROOTFS/var/lib/dpkg/status"
[[ -f $STATUS ]] || die "missing dpkg status: $STATUS"
[[ -r $STATUS ]] || die "unreadable dpkg status (fail closed): $STATUS"

# Installed packages: Status contains "install ok installed"
mapfile -t INSTALLED < <(
  awk '
    BEGIN { RS=""; FS="\n" }
    {
      pkg=""; st="";
      for (i=1;i<=NF;i++) {
        if ($i ~ /^Package: /) pkg=substr($i,10)
        if ($i ~ /^Status: /) st=substr($i,9)
      }
      if (pkg != "" && st ~ /install ok installed/) print pkg
    }
  ' "$STATUS" | LC_ALL=C sort -u
) || die "failed to parse dpkg status (fail closed): $STATUS"

hits=()
for pkg in "${INSTALLED[@]}"; do
  if pkg_is_forbidden "$pkg"; then
    hits+=("$pkg")
  fi
done

if [[ $PRINT_HITS -eq 1 ]]; then
  [[ ${#hits[@]} -gt 0 ]] && printf '%s\n' "${hits[@]}"
  exit 0
fi

if [[ ${#hits[@]} -gt 0 ]]; then
  printf '%s: FAIL: forbidden packages installed:\n' "$ME" >&2
  printf '  %s\n' "${hits[@]}" >&2
  exit 1
fi

printf '%s: OK (%d installed packages checked)\n' "$ME" "${#INSTALLED[@]}"
exit 0
