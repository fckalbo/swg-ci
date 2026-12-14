#!/usr/bin/env bash
set -euo pipefail
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
from app.main import app
paths = []
for r in app.routes:
    p = getattr(r, "path", None)
    if p and "phish" in p:
        paths.append((p, getattr(r, "methods", None), getattr(r, "endpoint", None)))
print("phish routes:")
for p, m, e in sorted(paths, key=lambda x: x[0]):
    print(p, m, getattr(e, "__module__", None), getattr(e, "__name__", None))
PY
