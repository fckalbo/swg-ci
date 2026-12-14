#!/usr/bin/env python3
import subprocess
from pathlib import Path

for p in Path("/home/swg/swg-project/certs").rglob("*"):
    if not p.is_file():
        continue
    if p.suffix.lower() not in {".crt", ".pem", ".cer", ".bak"} and "ca" not in p.name.lower():
        continue
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-in", str(p), "-noout", "-subject"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except Exception:
        continue
    if "Pilot" in out or "AI-SWG" in out or "GUI Lab" in out or "Browser GUI" in out:
        print(f"{p}: {out.strip()}")
