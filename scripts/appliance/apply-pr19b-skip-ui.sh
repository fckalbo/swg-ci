#!/usr/bin/env bash
set -euo pipefail
export PR19B_SKIP_ADMIN_UI=1
exec /home/swg/swg-project/scripts/appliance/apply-pr19b-directory-login.sh
