#!/usr/bin/env bash
# Export committed OpenAPI spec from sidecar FastAPI app.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
python3 -c "
import json, sys
sys.path.insert(0, 'sidecar')
from app.main import app
Path = __import__('pathlib').Path
Path('docs/api').mkdir(parents=True, exist_ok=True)
Path('docs/api/openapi.json').write_text(json.dumps(app.openapi(), indent=2))
print('Wrote docs/api/openapi.json')
"
