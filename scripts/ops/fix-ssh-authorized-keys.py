#!/usr/bin/env python3
"""One-shot: restore SSH authorized_keys from installer backup (break-glass)."""
from __future__ import annotations

import glob
import shutil
import sys
from pathlib import Path

AUTH = Path.home() / ".ssh" / "authorized_keys"
backups = sorted(glob.glob(str(Path.home() / ".ssh" / "authorized_keys.bak.*")))
if not backups:
    print("no authorized_keys backup found", file=sys.stderr)
    sys.exit(1)
latest = backups[-1]
shutil.copy2(latest, AUTH)
AUTH.chmod(0o600)
print(f"restored {AUTH} from {latest}")
