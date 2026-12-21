#!/usr/bin/env bash
# W6F-LABA-ALERTS (LABA-16): /var/log sat at 100 % for 4 minutes and nothing gave space back. The
# image ships an explicit cap for the system journal on /var/log (journald), small enough to leave
# rsyslog room on the 6 GiB /var/log volume, and a free-space floor journald keeps by deleting its
# own oldest files. It never touches /var/log/audit or the host agent's /var/log/ai-swg (evidence).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
python3 - "$REPO_ROOT" <<'PY'
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
ME = "test_w6f_journald_cap"


def fail(msg: str) -> None:
    raise SystemExit(f"{ME}: FAIL: {msg}")


def size_bytes(text: str) -> int:
    m = re.fullmatch(r"(\d+)([KMGT]?)", text.strip())
    if not m:
        fail(f"cannot read the size {text!r}")
    return int(m.group(1)) * {"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}[m.group(2)]


dropin = root / "packaging/image/files/journald.conf.d-90-amastan-log-cap.conf"
if not dropin.is_file():
    fail(f"missing {dropin.relative_to(root)}")
body = dropin.read_text()
if not re.search(r"(?m)^\[Journal\]\s*$", body):
    fail("the drop-in has no [Journal] section")
values = dict(re.findall(r"(?m)^\s*(SystemMaxUse|SystemKeepFree|SystemMaxFileSize)\s*=\s*(\S+)\s*$", body))
for key in ("SystemMaxUse", "SystemKeepFree"):
    if key not in values:
        fail(f"the drop-in does not set {key}")

user_data = (root / "packaging/image/http/user-data").read_text()
m = re.search(r"name:\s*varlog\s*,.*?size:\s*(\d+[KMGT])\s*\}", user_data)
if not m:
    fail("cannot read the /var/log volume size in packaging/image/http/user-data")
varlog = size_bytes(m.group(1))
max_use, keep_free = size_bytes(values["SystemMaxUse"]), size_bytes(values["SystemKeepFree"])
# The journal may use at most a quarter of /var/log; rsyslog and the host agent need the rest.
if max_use > varlog // 4:
    fail(f"SystemMaxUse={values['SystemMaxUse']} is more than a quarter of the {m.group(1)} /var/log volume")
# journald gives space back before /var/log is 85 % full (HostDiskSpaceLow).
if keep_free < int(varlog * 0.15):
    fail(f"SystemKeepFree={values['SystemKeepFree']} is below 15 % of the {m.group(1)} /var/log volume")
if re.search(r"(?mi)^\s*Storage\s*=\s*(volatile|none)\s*$", body):
    fail("the drop-in must not stop the journal from persisting")

harden = (root / "packaging/image/scripts/04-harden-os.sh").read_text()
want = re.compile(
    r'install -m 0644 "\$FILES_DIR/journald\.conf\.d-90-amastan-log-cap\.conf"\s*\\?\s*'
    r"/etc/systemd/journald\.conf\.d/90-amastan-log-cap\.conf"
)
if not want.search(harden):
    fail("04-harden-os.sh does not install the drop-in to /etc/systemd/journald.conf.d/90-amastan-log-cap.conf")
if "install -d -m 0755 /etc/systemd/journald.conf.d" not in harden:
    fail("04-harden-os.sh does not create /etc/systemd/journald.conf.d")

# Nothing the image installs prunes the audit evidence (a deleting command on the same line).
deleting = re.compile(r"\brm\b|-delete\b|\btruncate\b|\bshred\b|vacuum")
for path in [*(root / "packaging/image/files").rglob("*"), *(root / "packaging/image/scripts").glob("*.sh")]:
    if not path.is_file():
        continue
    for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if deleting.search(line) and ("/var/log/audit" in line or "/var/log/ai-swg" in line):
            fail(f"{path.relative_to(root)}:{n} may delete audit evidence: {line.strip()}")
print(f"{ME}: PASS (journal max {values['SystemMaxUse']}, keep free {values['SystemKeepFree']}, /var/log {m.group(1)})")
PY
