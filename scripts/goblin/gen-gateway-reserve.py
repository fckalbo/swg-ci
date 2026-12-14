#!/usr/bin/env python3
"""Deprecated entrypoint — use scripts/goblin/gateway_reserve_gen.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gateway_reserve_gen import main

if __name__ == "__main__":
    raise SystemExit(main())