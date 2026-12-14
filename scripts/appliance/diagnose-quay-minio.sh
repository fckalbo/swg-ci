#!/usr/bin/env bash
# Diagnose-only: do not recreate Redis/Mongo/Minio.
set -euo pipefail
echo "== compose image"
python3 - <<'PY'
from pathlib import Path
p=Path("/home/swg/swg-project/docker-compose.yml")
in_minio=False
for i,line in enumerate(p.read_text().splitlines(),1):
    if line.startswith("  minio:"):
        in_minio=True
    if in_minio:
        print(f"{i}:{line}")
        if line.strip().startswith("image:") or "401" in line or "Quay" in line:
            pass
        if in_minio and line.startswith("  ") is False and i>1:
            break
        if in_minio and line.startswith("  ") and not line.startswith("    ") and not line.startswith("  minio:"):
            if i>180:
                break
PY
grep -n "minio:" -A 8 /home/swg/swg-project/docker-compose.yml | head -20
echo "== live minio container (do not recreate)"
docker ps | grep -i minio || echo "no minio container in docker ps"
echo "== pull probe (may 401)"
set +e
docker pull quay.io/minio/minio:latest
echo "pull_exit=$?"
set -e
echo "== docker info registry"
docker info 2>/dev/null | grep -i -E 'Registry|Username' || true
echo "OK: diagnose-only complete"
