#!/usr/bin/env bash
# W1-H: the build VM must fetch its autoinstall seed from the host, not from its own loopback.
#
# Packer's HTTP server is bound to 127.0.0.1 (W1-D: the seed carries the LUKS bootstrap key).
# With that bind, the qemu plugin puts 127.0.0.1 into {{ .HTTPIP }}, so a boot command that uses
# {{ .HTTPIP }} tells the guest to fetch from the guest's own loopback and the installer stops at
# its prompt (W1 QA proof: ds=nocloud-net\;s=http://127.0.0.1:8841/). The guest reaches the host
# through QEMU user networking at the -netdev "host=" address (QEMU default 10.0.2.2 in 10.0.2.0/24).
#
# This test renders the boot command the way the build does (the template's locals and the values
# Packer substitutes) without Packer or a VM, and fails when a seed URL points at loopback, at
# {{ .HTTPIP }} while the server is bound to loopback, or anywhere but the user-net host address.
# It also checks itself: the W1 bug (and a literal 127.0.0.1) must make it fail.
#
# Run: /home/odinzero/vm-work/team/bin/capped -m 4G -- bash tests/productization/image/test_packer_boot_seed_url.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PKR="$ROOT/packaging/image/packer.pkr.hcl"
fail=0
pass() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }

command -v python3 >/dev/null 2>&1 || { echo "FAIL: python3 required to render the boot command"; echo "RESULT: FAIL"; exit 1; }
[[ -f $PKR ]] || { echo "FAIL: $PKR missing"; echo "RESULT: FAIL"; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# check_template FILE: prints the rendered seed URLs and one line per problem; exit 0 only if clean.
check_template() {
  python3 -I - "$1" <<'PY'
import ipaddress, re, sys

src = open(sys.argv[1], encoding="utf-8").read()
# Drop comments (# and //) outside strings: good enough for this template's style.
lines = []
for line in src.splitlines():
    out, in_str, i = [], False, 0
    while i < len(line):
        c = line[i]
        if c == '"' and (i == 0 or line[i - 1] != "\\"):
            in_str = not in_str
        if not in_str and (c == "#" or line.startswith("//", i)):
            break
        out.append(c)
        i += 1
    lines.append("".join(out))
code = "\n".join(lines)
problems = []

def block(name):
    m = re.search(r'^\s*' + name + r'\s*=\s*\[', code, re.M)
    if not m:
        return None
    depth, i = 0, m.end() - 1
    while i < len(code):
        if code[i] == "[":
            depth += 1
        elif code[i] == "]":
            depth -= 1
            if depth == 0:
                return code[m.end():i]
        i += 1
    return None

# locals: name = "literal" | cidrhost(local.x, n) | var.x ? "a" : "b" (both branches rendered).
loc_m = re.search(r'^locals\s*\{(.*?)^\}', code, re.M | re.S)
raw_locals = {}
if loc_m:
    for m in re.finditer(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$', loc_m.group(1), re.M):
        raw_locals[m.group(1)] = m.group(2)
def resolve(name, seen=()):
    """All values a local can take, or None when this test cannot render it."""
    if name not in raw_locals or name in seen:
        return None
    expr = raw_locals[name]
    m = re.fullmatch(r'"([^"$]*)"', expr)
    if m:
        return [m.group(1)]
    m = re.fullmatch(r'cidrhost\(\s*local\.([A-Za-z0-9_]+)\s*,\s*(\d+)\s*\)', expr)
    if m:
        nets = resolve(m.group(1), seen + (name,))
        if nets is None or len(nets) != 1:
            return None
        return [str(ipaddress.ip_network(nets[0])[int(m.group(2))])]
    m = re.fullmatch(r'var\.[A-Za-z0-9_]+\s*\?\s*"([^"$]*)"\s*:\s*"([^"$]*)"', expr)
    if m:
        return [m.group(1), m.group(2)]
    return None

def render_locals(s, where):
    """Every rendering of s over the values of the locals it uses."""
    names = sorted(set(re.findall(r'\$\{local\.([A-Za-z0-9_]+)\}', s)))
    variants = [s]
    for n in names:
        vals = resolve(n)
        if vals is None:
            problems.append(f"{where}: cannot render ${{local.{n}}} (unsupported expression)")
            continue
        variants = [v.replace("${local.%s}" % n, val) for v in variants for val in vals]
    return variants

# What Packer puts into {{ .HTTPIP }}: the bind address when set (W1 proof), else 10.0.2.2.
bind_m = re.search(r'^\s*http_bind_address\s*=\s*"([^"]*)"', code, re.M)
bind = bind_m.group(1) if bind_m else "0.0.0.0"
httpip = bind if bind not in ("", "0.0.0.0") else "10.0.2.2"
def is_loopback(host):
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
bind_is_loopback = is_loopback(bind)

# The guest's view of the host: -netdev user,...host=H (or .2 of net=, or QEMU's 10.0.2.2).
qa = block("qemuargs") or ""
netdevs = re.findall(r'\[\s*"-netdev"\s*,\s*"([^"]*)"\s*\]', qa)
if len(netdevs) != 1:
    problems.append(f"qemuargs: expected exactly one -netdev, found {len(netdevs)}")
    guest_host = None
else:
    nds = render_locals(netdevs[0], "-netdev")
    if len(nds) != 1:
        problems.append("-netdev renders to more than one value")
    nd = nds[0]
    print(f"netdev: {nd}")
    opts = dict(o.split("=", 1) for o in nd.split(",")[1:] if "=" in o)
    if not nd.startswith("user,"):
        problems.append("-netdev is not QEMU user-mode networking; this test does not know the host address")
        guest_host = None
    elif "host" in opts:
        guest_host = opts["host"]
    elif "net" in opts:
        guest_host = str(ipaddress.ip_network(opts["net"], strict=False)[2])
    else:
        guest_host = "10.0.2.2"
    if guest_host and "net" in opts and ipaddress.ip_address(guest_host) not in ipaddress.ip_network(opts["net"], strict=False):
        problems.append(f"-netdev host={guest_host} is outside net={opts['net']}")
    if "hostfwd" in opts and not opts["hostfwd"].startswith("tcp:127.0.0.1:"):
        problems.append(f"-netdev hostfwd not on 127.0.0.1: {opts['hostfwd']}")

if "{{ .HTTPIP }}" in code and bind_is_loopback:
    for n, l in enumerate(code.splitlines(), 1):
        if "{{ .HTTPIP }}" in l:
            problems.append(f"line {n}: uses {{{{ .HTTPIP }}}} while http_bind_address={bind}: the guest gets its own loopback")

bc = block("boot_command")
if bc is None:
    problems.append("no boot_command")
    bc = ""
typed_raw = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', bc))
seeds = []
for typed in render_locals(typed_raw, "boot_command"):
    # Packer's values: HTTPIP as the plugin fills it, HTTPPort kept as a marker.
    typed = typed.replace("{{ .HTTPIP }}", httpip).replace("{{ .HTTPPort }}", "@HTTPPORT@")
    typed = re.sub(r'\$\{var\.[A-Za-z0-9_]+\}', '', typed).replace("\\\\", "\\")
    found = re.findall(r'(?:ds=nocloud-net\\?;s=|amastan\.seed=)(\S+)', typed)
    if not found:
        problems.append("boot_command has no seed URL (ds=nocloud-net;s= / amastan.seed=)")
    if not re.search(r'ds=nocloud-net\\?;s=http://', typed):
        problems.append("boot_command has no ds=nocloud-net;s=http:// seed")
    seeds += found
for s in sorted(set(seeds)):
    print(f"seed: {s}")
    m = re.fullmatch(r'http://([^/:]+):@HTTPPORT@/', s)
    if not m:
        problems.append(f"seed URL {s} is not http://<host>:{{{{ .HTTPPort }}}}/")
        continue
    host = m.group(1)
    if is_loopback(host):
        problems.append(f"seed URL {s} points at the guest's own loopback")
    elif guest_host and host != guest_host:
        problems.append(f"seed URL host {host} is not the user-net host address {guest_host}")
for p in problems:
    print(f"PROBLEM: {p}")
sys.exit(1 if problems else 0)
PY
}

# 1. The real template.
if out=$(check_template "$PKR" 2>&1); then
  pass "boot command seed URLs reach the host through user-mode networking"
  printf '%s\n' "$out" | sed 's/^/  /'
else
  bad "boot command seed URL is wrong in $PKR"
  printf '%s\n' "$out" | sed 's/^/  /'
fi
grep -qE '^\s*http_bind_address\s*=\s*"127\.0\.0\.1"' "$PKR" && pass "http_bind_address still 127.0.0.1" || bad "http_bind_address is no longer 127.0.0.1"

# 2. Self-check: the W1 bug and a literal loopback must fail this test.
mutate() { # $1 name, $2 sed expression applied to the seed host in the boot command, $3 expected problem
  local f="$work/$1.pkr.hcl"
  sed -E "/^\s*\"linux \/casper\/vmlinuz/ $2" "$PKR" >"$f"
  cmp -s "$f" "$PKR" && { bad "self-check $1: mutation did not change the template"; return; }
  if check_template "$f" >"$work/$1.out" 2>&1; then
    bad "self-check $1: a broken seed URL passed"; sed 's/^/  /' "$work/$1.out"
  elif grep -qF -- "$3" "$work/$1.out"; then
    pass "self-check $1: rejected ($(grep -m1 -F -- "$3" "$work/$1.out" | cut -c1-120))"
  else
    bad "self-check $1: rejected, but not for the expected reason ($3)"; sed 's/^/  /' "$work/$1.out"
  fi
}
mutate httpip 's#http://[^:/]+:#http://{{ .HTTPIP }}:#g' "while http_bind_address=127.0.0.1"
mutate loopback 's#http://[^:/]+:#http://127.0.0.1:#g' "points at the guest's own loopback"
mutate wronghost 's#http://[^:/]+:#http://10.0.2.3:#g' "is not the user-net host address"

if [[ $fail -ne 0 ]]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: PASS"
