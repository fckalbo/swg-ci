#!/usr/bin/env python3
"""ForceCommand-safe: assert PR18 hydrate is importable inside sidecar."""
from app.correlation import hydrate, store

assert callable(hydrate.hydrate_case_detail)
assert callable(store.serialize_case)
print("OK: hydrate+store", flush=True)
