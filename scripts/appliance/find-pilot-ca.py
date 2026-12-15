#!/usr/bin/env python3
import re
import subprocess
from pathlib import Path

# W4-CA transition: exact CNs only (no substring widening).
ALLOWED_CA_CNS = ("AI-SWG Pilot CA", "Amastan Appliance CA")


def subject_matches_allowed_ca(subject: str) -> bool:
    """True when openssl -subject names an allowed CN exactly (not a longer string)."""
    m = re.search(r"(?:^|[,/])\s*CN\s*=\s*([^,/]+)", subject.replace("subject=", ","))
    if not m:
        return False
    return m.group(1).strip() in ALLOWED_CA_CNS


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
        if subject_matches_allowed_ca(out):
            print(f"{p}: {out.strip()}")

print("--- keys ---")
for root in roots[:1]:
    for p in root.rglob("*.key"):
        st = p.stat()
        print(f"{p} uid={st.st_uid} mode={oct(st.st_mode)} size={st.st_size}")
