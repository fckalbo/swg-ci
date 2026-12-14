#!/usr/bin/env bash
# Fail if any file under third_party/goblin differs from PIN (commit + sha256 list).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PIN="${ROOT}/third_party/goblin/PIN"

if [[ ! -f "${PIN}" ]]; then
  echo "ERROR: missing ${PIN}" >&2
  exit 1
fi

expected_commit=""
declare -A expected_sum=()
in_files=0
while IFS= read -r line || [[ -n "${line}" ]]; do
  line="${line%%#*}"
  line="$(echo "${line}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  [[ -z "${line}" ]] && continue
  if [[ "${line}" == commit=* ]]; then
    expected_commit="${line#commit=}"
    continue
  fi
  if [[ "${line}" == files: ]]; then
    in_files=1
    continue
  fi
  if (( in_files )); then
    sum="${line%% *}"
    path="${line#*  }"
    path="${path#./}"
    expected_sum["${path}"]="${sum}"
  fi
done <"${PIN}"

if [[ -z "${expected_commit}" ]]; then
  echo "ERROR: PIN missing commit=" >&2
  exit 1
fi

missing=0
mismatch=0
extra=0

for path in "${!expected_sum[@]}"; do
  full="${ROOT}/third_party/goblin/${path}"
  if [[ ! -f "${full}" ]]; then
    echo "MISSING: ${path}" >&2
    missing=$((missing + 1))
    continue
  fi
  got="$(sha256sum "${full}" | awk '{print $1}')"
  if [[ "${got}" != "${expected_sum[${path}]}" ]]; then
    echo "MISMATCH: ${path}" >&2
    mismatch=$((mismatch + 1))
  fi
done

while IFS= read -r rel; do
  rel="${rel#./}"
  [[ "${rel}" == PIN ]] && continue
  if [[ -z "${expected_sum[${rel}]+x}" ]]; then
    echo "EXTRA (not in PIN): ${rel}" >&2
    extra=$((extra + 1))
  fi
done < <(cd "${ROOT}/third_party/goblin" && find . -type f | LC_ALL=C sort)

if (( missing || mismatch || extra )); then
  echo "FAIL: pin verify (missing=${missing} mismatch=${mismatch} extra=${extra}) commit=${expected_commit}" >&2
  exit 1
fi

echo "OK: third_party/goblin matches PIN commit=${expected_commit} (${#expected_sum[@]} files)"