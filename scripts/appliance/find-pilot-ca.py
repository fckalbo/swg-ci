#!/usr/bin/env python3
import os
import subprocess
from pathlib import Path

want = "AI-SWG Pilot CA"
roots = [
    Path("/home/swg/swg-project/certs"),
    Path("/home/swg/swg-project/dist"),
    Path("/var/lib/swg"),
]
for root in roots:
    if not root.exists():
        continue
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if p.suffix.lower() not in {".crt", ".pem", ".cer"} and p.name not in {"ca.crt", "ca.pem"}:
            if "ca" not in p.name.lower():
                continue
        try:
            out = subprocess.check_output(
                ["openssl", "x509", "-in", str(p), "-noout", "-subject"],
                stderr=subprocess.DEVNULL,
                text=True,
            )
        except Exception:
            continue
        if want in out or "Pilot CA" in out or "GUI Lab" in out:
            print(f"{p}: {out.strip()}")

print("--- keys ---")
for root in roots[:1]:
    for p in root.rglob("*.key"):
        st = p.stat()
        print(f"{p} uid={st.st_uid} mode={oct(st.st_mode)} size={st.st_size}")
