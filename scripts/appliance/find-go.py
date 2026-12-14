#!/usr/bin/env python3
import os

cands = [
    "/usr/local/go/bin/go",
    "/usr/lib/go/bin/go",
    "/snap/bin/go",
    "/home/swg/go/bin/go",
    "/home/swg/sdk/go/bin/go",
    "/usr/bin/go",
    "/usr/lib/go-1.22/bin/go",
    "/usr/lib/go-1.23/bin/go",
]
for p in cands:
    if os.path.exists(p):
        print(p)
print("PATH=" + os.environ.get("PATH", ""))
