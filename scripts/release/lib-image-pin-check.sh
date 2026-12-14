#!/usr/bin/env bash
# Return 0 when every image ref is digest-pinned or amastan/*:<git-sha>.
set -euo pipefail

amastan_image_is_pinned() {
  local img=$1
  if [[ "$img" == *@sha256:* ]]; then
    return 0
  fi
  if [[ "$img" =~ ^amastan/[a-z0-9._-]+:[a-f0-9]{7,40}$ ]]; then
    return 0
  fi
  if [[ "$img" =~ ^goblin-(control|runner):[a-f0-9]{7,40}$ ]]; then
    return 0
  fi
  return 1
}