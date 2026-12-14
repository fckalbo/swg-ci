#!/usr/bin/env python3
import os
import subprocess
from pathlib import Path

root = Path("/home/swg/swg-project/certs")
for p in sorted(root.glob("*.crt")):
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-in", str(p), "-noout", "-subject", "-issuer", "-fingerprint", "-sha256"],
            text=True,
            stderr=subprocess.STDOUT,
        )
        print(f"== {p.name} ==")
        print(out.strip())
        print()
    except subprocess.CalledProcessError as e:
        print(f"== {p.name} FAIL == {e.output}")
