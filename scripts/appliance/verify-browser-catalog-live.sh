#!/usr/bin/env bash
# Live sidecar-a env + volume + catalog routes after leftover rebuild.
set -euo pipefail
docker exec swg-project-sidecar-a-1 printenv BROWSER_PACKAGES_DIR
docker exec swg-project-sidecar-a-1 ls -ld /var/lib/swg/browser-packages
docker exec swg-project-sidecar-a-1 python -c 'from app.browser_catalog.policy import browser_policy_keys; k=browser_policy_keys(gateway=True); assert set(k)=={"edge","chrome","firefox","brave"}; print("policy", ",".join(sorted(k)))'
code="$(docker exec swg-project-sidecar-a-1 python -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8000/health").status)')"
echo "health ${code}"
echo "OK: browser catalog live"
