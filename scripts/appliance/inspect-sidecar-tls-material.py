#!/usr/bin/env python3
import os
import stat
import subprocess
from pathlib import Path

root = Path("/home/swg/swg-project")
for name in ("certs/ca.crt", "certs/ca.key", "certs/server.crt", "certs/server.key", "certs/sidecar-8443.pem"):
    p = root / name
    if not p.exists():
        print(f"MISSING {name}")
        continue
    st = p.stat()
    mode = stat.filemode(st.st_mode)
    print(f"{name} {mode} uid={st.st_uid} gid={st.st_gid} size={st.st_size} read={os.access(p, os.R_OK)}")

crt = root / "certs/server.crt"
if crt.exists() and os.access(crt, os.R_OK):
    out = subprocess.check_output(["openssl", "x509", "-in", str(crt), "-noout", "-subject", "-ext", "subjectAltName"], text=True)
    print("server.crt\n" + out)
ca = root / "certs/ca.crt"
if ca.exists() and os.access(ca, os.R_OK):
    out = subprocess.check_output(["openssl", "x509", "-in", str(ca), "-noout", "-subject"], text=True)
    print("ca.crt " + out.strip())
