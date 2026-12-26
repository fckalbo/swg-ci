#!/usr/bin/env bash
# shellcheck disable=SC2016
# SC2016: the patterns are literal MSI / PowerShell text ([PROP], $var), never expanded here.
# P2 M3-ROLLBACK-LEFTOVERS (W6F live run 4, check M3): msiexec /i /qn ENROLLCODE=... SERVER=<the
# management address :8080> failed with 1603 as it should, but Windows Installer rolled back only the
# MSI's own part (C:\Program Files\Amastan\AgentPackage, the Apps entry). Everything the deferred
# SwgInstall action (Install-SWG-Agent.ps1 as SYSTEM) had done stayed: service SWGAgent Running from
# C:\Program Files\AI-SWG, the 'SWG Agent' task, HKLM\SOFTWARE\Policies\AI-SWG, PILOT_STATE_DIR, the
# appliance CA in LocalMachine Root and the proxy, with no Apps entry to remove them. The enrolment
# state an earlier msiexec /x keeps was there, so the orphan service resumed as the earlier device and
# heartbeated to the appliance on :8443.
# The rule checked here: a failed first install leaves the PC as it was before it started.
#   - SwgRollback / SwgRollbackPurge are rollback custom actions (SYSTEM) scheduled after InstallFiles
#     and before SwgInstall: when SwgInstall, SwgEnroll or anything after them fails, Windows Installer
#     runs the one that was scheduled. Both run the same Uninstall-SWG-Agent.ps1 as SwgUninstall
#     (it removes only what is provably the agent's, and a proxy only when it is a value the install
#     or the agent recorded: run 3 G/H), with its output in C:\Windows\Logs\Amastan-Agent-Rollback.log.
#   - Only a first install with no agent on the PC is undone: NOT Installed (repair), NOT REMOVE,
#     NOT WIX_UPGRADE_DETECTED (major upgrade: the build pins RemoveExistingProducts at 6601, after
#     InstallFinalize, so a failed upgrade keeps the old product, its Apps entry, its agent and its
#     enrolment; wixl 0.101 only orders it after InstallValidate, and a probe .wxs got 1401, where a
#     failed upgrade would leave no Apps entry), NOT SwgPriorAgent (service SWGAgent was
#     already there: an earlier zip or MSI install a failed MSI must never remove).
#   - Enrolment state: -PurgeState only when the state folder was not there before this install
#     (SwgPriorState, AppSearch on C:\ProgramData\AI-SWG\pilot before anything runs), so a device this
#     install enrolled never resumes later; a folder that was there (an earlier agent's, kept by
#     msiexec /x) is kept. Residual (documented): with that folder there, a device this install
#     enrolled before a later action failed stays in it.
#   - -PurgeState also removes C:\ProgramData\AI-SWG when it is then empty (never with -Recurse).
# P2 B2-FAILED-MSI-REPLACES-AGENT-BINARIES (W6F live run 5b): msiexec /i /qn ENROLLCODE=... SERVER=<refused>
# over an agent installed by script failed with 1603 and skipped both rollback actions (SwgPriorAgent), as
# it should, but SwgInstall (4010) had already replaced the agent's binaries, restarted its service and
# rewritten its proxy bypass list before SwgEnroll (4020) refused the address. The rule checked here
# (section 7): with ENROLLCODE + SERVER, SwgPrecheck checks SERVER with the enrolment's own rules
# (Enroll-SWG-Agent.ps1 -CheckServer, no code) after InstallFiles and before SwgRollback / SwgInstall,
# whenever SwgEnroll would run, so a refused address fails the install before the PC is changed.
# Static checks: no Windows or msiexec on the runner (python3 evaluates the MSI conditions for each
# case). What only a live run proves is listed in the W6F report.
# Every check runs and is reported; the exit code is 1 when any check fails.
# The public CI copy carries no private docs (only two CI fixtures under docs/): with no
# docs/release-notes/ directory (private-only), the three guide wording greps print one named SKIP
# line and their .wxs halves run on their own. With docs/release-notes/ there, a missing guide or a
# missing sentence fails as before.
# Run: bash tests/pilot/test_swg_agent_msi_rollback.sh
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
P="${REPO_ROOT}/scripts/pilot"
WXS="${REPO_ROOT}/packaging/windows/SWG-Agent.wxs"
MSIB="${P}/build-swg-agent-msi.sh"
COMMON="${P}/SWG-Agent-Common.ps1"
UNINST="${P}/Uninstall-SWG-Agent.ps1"
ENR="${P}/Enroll-SWG-Agent.ps1"
DOC="${REPO_ROOT}/docs/ops/windows-agent-mass-deploy.md"
WF="${REPO_ROOT}/.github/workflows/test.yml"
# Keyed on the private docs set (docs/release-notes/, never in the public copy), never on the guide
# file: docs/release-notes/ there and the guide gone is a FAIL.
have_docs=0
[[ -d "${REPO_ROOT}/docs/release-notes" ]] && have_docs=1

failures=0
fail() { printf 'FAIL: %s\n' "$*"; failures=$((failures + 1)); }
ok() { printf 'ok: %s\n' "$*"; }

need=("${WXS}" "${MSIB}" "${COMMON}" "${UNINST}" "${ENR}" "${WF}")
((have_docs)) && need+=("${DOC}")
for f in "${need[@]}"; do
  [[ -f "${f}" ]] || { printf 'FAIL: missing %s\n' "${f}"; exit 1; }
done

if ! command -v python3 >/dev/null 2>&1; then
  fail "python3 is needed to check the MSI rollback (a check that cannot run must fail)"
else
  out="$(python3 -I - "${WXS}" "${MSIB}" "${COMMON}" "${UNINST}" "${ENR}" 2>&1 <<'PY'
import re
import sys
import xml.etree.ElementTree as ET


def say(good, msg):
    print(("ok: " if good else "FAIL: ") + msg)


W = "{http://schemas.microsoft.com/wix/2006/wi}"
root = ET.parse(sys.argv[1]).getroot()
build = open(sys.argv[2], encoding="utf-8").read()
common = open(sys.argv[3], encoding="utf-8").read()
uninst = open(sys.argv[4], encoding="utf-8").read()
enr = open(sys.argv[5], encoding="utf-8").read()
cas = {ca.get("Id"): ca for ca in root.iter(W + "CustomAction")}
conds = {c.get("Action"): (c.text or "").strip() for c in root.iter(W + "Custom")}
ROLLBACK, INSCRIPT, NOIMP, IGNORE, HIDE = 0x100, 0x400, 0x800, 0x40, 0x2000
RB = ("SwgRollback", "SwgRollbackPurge")

# --- 1. Two rollback actions run the shipped uninstaller as SYSTEM, output in a named log ---------
ps = "/d /c [SWGPS] -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"[INSTALLDIR]Uninstall-SWG-Agent.ps1\""
want_cmd = {
    "SwgRollback": ps + ' > "[WindowsFolder]Logs\\Amastan-Agent-Rollback.log" 2>&1',
    "SwgRollbackPurge": ps + ' -PurgeState > "[WindowsFolder]Logs\\Amastan-Agent-Rollback.log" 2>&1',
}
for cid in RB:
    ca = cas.get(cid)
    say(ca is not None and ca.get("Property") == "SWGCMD" and ca.get("Execute") == "rollback"
        and ca.get("Impersonate") == "no" and ca.get("Return") != "ignore",
        "%s: rollback action, cmd.exe (SWGCMD) as SYSTEM (Impersonate=no)" % cid)
    got = ca.get("ExeCommand") if ca is not None else None
    say(got == want_cmd[cid], "%s: runs %r (got %r)" % (cid, want_cmd[cid], got))
su = cas.get("SwgUninstall")
say(su is not None and (su.get("ExeCommand") or "").startswith(ps + " > "),
    "the rollback runs the same Uninstall-SWG-Agent.ps1 as SwgUninstall (proxy only when provably the agent's: run 3 G/H)")
say(not any(re.search(r"\[(ENROLLCODE|SwgEnroll)\]", (cas[c].get("ExeCommand") or "")) for c in RB if c in cas),
    "the rollback command lines never format the enrolment code or SwgEnroll's CustomActionData")

# --- 2. Table fixes: wixl drops Execute="rollback"; the build sets the type and fails without it ---
upd = {a: int(t) for t, a in re.findall(r"UPDATE CustomAction SET Type=(\d+) WHERE Action='(\w+)'", build)}
want_t = 50 | ROLLBACK | INSCRIPT | NOIMP  # exe named by a property, rollback, in-script, no impersonation
for cid in RB:
    t = upd.get(cid)
    say(t == want_t == 3378, "%s: CustomAction.Type %s (want 3378 = 50 + rollback 0x100 + 0x400 + no-impersonate 0x800)" % (cid, t))
    say(t is not None and not t & (IGNORE | HIDE),
        "%s: no 0x40 / HideTarget (its /l*v line names the rollback log)" % cid)
    say(("grep -qE '^%s[[:space:]]+%d[[:space:]]' CustomAction.idt" % (cid, want_t)) in build,
        "build fails unless CustomAction.idt has %s %d" % (cid, want_t))

# --- 3. Order: after InstallFiles (the uninstaller is in INSTALLDIR), before SwgInstall ------------
seq = {a: int(s) for s, a in re.findall(r"UPDATE InstallExecuteSequence SET Sequence=(\d+) WHERE Action='(\w+)'", build)}
wseq = {c.get("Action"): int(c.get("Sequence")) for c in root.iter(W + "Custom") if c.get("Sequence")}
say(4000 < seq.get("SwgRollback", 0) < seq.get("SwgRollbackPurge", 0) < seq.get("SwgInstall", 0) < seq.get("SwgEnroll", 0),
    "InstallFiles 4000 < SwgRollback %s < SwgRollbackPurge %s < SwgInstall %s < SwgEnroll %s"
    % (seq.get("SwgRollback"), seq.get("SwgRollbackPurge"), seq.get("SwgInstall"), seq.get("SwgEnroll")))
say(all(wseq.get(c) is not None and wseq.get(c) == seq.get(c) for c in RB),
    "the .wxs and the build agree on the rollback sequence (%r / %r)" % ({c: wseq.get(c) for c in RB}, {c: seq.get(c) for c in RB}))
say(all(("grep -q '^%s.*%d' InstallExecuteSequence.idt" % (c, seq.get(c, -1))) in build for c in RB),
    "build fails unless InstallExecuteSequence.idt has both rollback actions at their sequence")
# The upgrade branch below is right only while the old product is removed after InstallFinalize: a
# failed upgrade then never touches it. wixl 0.101 orders RemoveExistingProducts only "after
# InstallValidate" (a probe .wxs got 1401, before InstallInitialize: the old product would be gone
# with no Apps entry), so the build pins it and fails without it.
say(seq.get("RemoveExistingProducts") == 6601
    and "grep -qE '^RemoveExistingProducts[[:space:]]+6601' InstallExecuteSequence.idt" in build
    and "grep -qE '^InstallFinalize[[:space:]]+6600' InstallExecuteSequence.idt" in build,
    "build pins RemoveExistingProducts at 6601 (after InstallFinalize 6600) and fails unless the table has it (%r)" % seq.get("RemoveExistingProducts"))
say("RemoveExistingProducts 6601" in open(sys.argv[1], encoding="utf-8").read(),
    "the .wxs condition matrix names RemoveExistingProducts 6601")

# --- 4. What existed before the install: AppSearch, private properties ---------------------------
# Private names (lowercase letters): msiexec never hands a private property from its command line to
# the elevated install, so nobody can force "keep" or "skip" from the command line.
svc = re.search(r"^\$script:SWGServiceName = '([^']+)'$", common, re.M)
svc = svc.group(1) if svc else None
state = re.search(r"^\$script:SWGStateDir = '([^']+)'$", common, re.M)
state = state.group(1) if state else None
props = {p.get("Id"): p for p in root.iter(W + "Property")}
pa = props.get("SwgPriorAgent")
rs = pa.find(W + "RegistrySearch") if pa is not None else None
say(rs is not None and rs.get("Root") == "HKLM" and rs.get("Key") == "SYSTEM\\CurrentControlSet\\Services\\%s" % svc
    and rs.get("Name") == "ImagePath" and rs.get("Win64") == "yes" and rs.get("Type") == "raw",
    "SwgPriorAgent: AppSearch reads HKLM\\SYSTEM\\CurrentControlSet\\Services\\%s ImagePath (64-bit view)" % svc)
want_path = None
if state and state.lower().startswith("c:\\programdata\\"):
    want_path = "[CommonAppDataFolder]" + state[len("C:\\ProgramData\\"):]
say(want_path == "[CommonAppDataFolder]AI-SWG\\pilot",
    "the state folder in SWG-Agent-Common.ps1 is ProgramData\\AI-SWG\\pilot (got %r)" % state)
# wixl has no DirectorySearch: the build creates DrLocator and adds the AppSearch row with msibuild.
dr = re.search(r"INSERT INTO DrLocator \(Signature_, Path, Depth\) VALUES \('(\w+)', '([^']*)', (\d+)\)", build)
ap = re.search(r"INSERT INTO AppSearch \(Property, Signature_\) VALUES \('(\w+)', '(\w+)'\)", build)
dr_path = dr.group(2).replace("\\\\\\\\", "\\") if dr else None
say("CREATE TABLE DrLocator (Signature_ CHAR(72) NOT NULL, Parent CHAR(72), Path CHAR(255), Depth SHORT PRIMARY KEY Signature_, Parent, Path)" in build,
    "build creates the DrLocator table (Windows Installer schema) that wixl does not write")
say(dr is not None and dr_path == want_path and dr.group(3) == "0",
    "DrLocator searches exactly %s, depth 0 (got %r)" % (want_path, dr_path))
say(ap is not None and dr is not None and ap.group(1) == "SwgPriorState" and ap.group(2) == dr.group(1),
    "AppSearch sets SwgPriorState from that DrLocator row")
say(dr is not None and ("grep -qF '%s' DrLocator.idt" % dr.group(1)) in build and "grep -qE '^SwgPriorState[[:space:]]' AppSearch.idt" in build,
    "build fails unless DrLocator.idt and AppSearch.idt hold the state folder search")
sec = re.search(r"UPDATE Property SET Value='([^']*)' WHERE Property='SecureCustomProperties'", build)
say(all(re.search(r"[a-z]", n) for n in ("SwgPriorAgent", "SwgPriorState")) and sec is not None and "SwgPrior" not in sec.group(1),
    "SwgPriorAgent / SwgPriorState are private (lowercase, not in SecureCustomProperties): not settable from the msiexec command line")


# --- 5. Conditions, evaluated the way Windows Installer does for each case ------------------------
def tokens(s):
    return re.findall(r'"[^"]*"|\(|\)|=|<>|[A-Za-z_][A-Za-z0-9_.]*', s)


def evaluate(cond, p):
    """Windows Installer condition subset: NOT, AND, OR, ( ), PROP, PROP="text", PROP<>"text".
    A property is true when it is set (not empty). Raises on anything else."""
    if not cond:
        return True
    t = tokens(cond)
    if "".join(t).replace(" ", "") != cond.replace(" ", ""):
        raise ValueError("condition outside the tested subset: %r" % cond)
    pos = [0]

    def peek():
        return t[pos[0]] if pos[0] < len(t) else None

    def take():
        pos[0] += 1
        return t[pos[0] - 1]

    def expr():
        v = term()
        while peek() == "OR":
            take()
            v = term() or v
        return v

    def term():
        v = factor()
        while peek() == "AND":
            take()
            v = factor() and v
        return v

    def factor():
        tok = take()
        if tok == "NOT":
            return not factor()
        if tok == "(":
            v = expr()
            if take() != ")":
                raise ValueError("unbalanced %r" % cond)
            return v
        val = p.get(tok, "")
        if peek() in ("=", "<>"):
            op, rhs = take(), take().strip('"')
            return (val == rhs) if op == "=" else (val != rhs)
        return bool(val)

    v = expr()
    if pos[0] != len(t):
        raise ValueError("trailing tokens in %r" % cond)
    return v


STATE = "C:\\ProgramData\\AI-SWG\\pilot\\"
cases = [
    # name, properties, which of SwgRollback / SwgRollbackPurge / SwgUninstall must be scheduled
    ("fresh PC, first install", {}, {"SwgRollbackPurge"}),
    ("M3: earlier agent removed by msiexec /x, its state kept", {"SwgPriorState": STATE}, {"SwgRollback"}),
    ("fresh PC with ENROLLCODE + SERVER", {"ENROLLCODE": "x", "SERVER": "http://d:8010"}, {"SwgRollbackPurge"}),
    ("agent installed from the zip (service there)", {"SwgPriorAgent": "C:\\Program Files\\AI-SWG\\SWG-Agent-Service.exe", "SwgPriorState": STATE}, set()),
    # REP 6601 (pinned above): a failed upgrade keeps the old product, its Apps entry and its agent.
    ("major upgrade of an older MSI", {"WIX_UPGRADE_DETECTED": "{OLD}", "SwgPriorAgent": "x", "SwgPriorState": STATE}, set()),
    ("major upgrade, old agent service gone", {"WIX_UPGRADE_DETECTED": "{OLD}", "SwgPriorState": STATE}, set()),
    ("major upgrade, no state folder", {"WIX_UPGRADE_DETECTED": "{OLD}", "SwgPriorAgent": "x"}, set()),
    ("repair of this product", {"Installed": "00:00:00", "SwgPriorAgent": "x", "SwgPriorState": STATE}, set()),
    ("msiexec /x", {"Installed": "00:00:00", "REMOVE": "ALL", "SwgPriorAgent": "x", "SwgPriorState": STATE}, {"SwgUninstall"}),
    ("old product removed by an upgrade", {"Installed": "00:00:00", "REMOVE": "ALL", "UPGRADINGPRODUCTCODE": "{NEW}", "SwgPriorAgent": "x"}, set()),
]
for name, p, want in cases:
    try:
        got = {a for a in ("SwgRollback", "SwgRollbackPurge", "SwgUninstall") if evaluate(conds.get(a, "FALSE_NOT_SCHEDULED"), p)}
    except ValueError as e:
        say(False, "%s: %s" % (name, e))
        continue
    say(got == want, "%s: scheduled %s (want %s)" % (name, sorted(got) or "nothing", sorted(want) or "nothing"))
say(conds.get("SwgInstall") == "NOT REMOVE", "SwgInstall still runs on every install and repair (NOT REMOVE)")
say(conds.get("SwgUninstall") == 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE',
    "SwgUninstall unchanged: a full uninstall, never the old product's removal inside an upgrade")

# --- 7. B2 (W6F run 5b): SERVER is checked before anything changes an agent already on the PC ------
PRE = ("SwgPrecheckData", "SwgPrecheck")
pre, pdata, enrca = cas.get("SwgPrecheck"), cas.get("SwgPrecheckData"), cas.get("SwgEnroll")
say(pre is not None and enrca is not None and pre.get("ExeCommand") is None and pre.get("BinaryKey") == enrca.get("BinaryKey")
    and pre.get("JScriptCall") == "SwgPrecheck" and pre.get("Execute") == "deferred" and pre.get("Impersonate") == "no"
    and pre.get("Return") == "check",
    "SwgPrecheck: deferred JScript (SwgEnroll's Binary, function SwgPrecheck) as SYSTEM, result checked (a refusal fails the install)")
pval = pdata.get("Value") if pdata is not None else None
say(pdata is not None and pdata.get("Property") == "SwgPrecheck" and pval == "[SERVER]|[SWGPS]|[INSTALLDIR]",
    "SwgPrecheckData sets SwgPrecheck's CustomActionData = [SERVER]|[SWGPS]|[INSTALLDIR] (got %r)" % pval)
say(pval is not None and not re.search(r"\[(ENROLLCODE|SwgEnroll)\]", pval),
    "SwgPrecheck's data never holds the enrolment code or SwgEnroll's CustomActionData")
hidden = {p.get("Id"): p.get("Value") for p in root.iter(W + "Property")}.get("MsiHiddenProperties") or ""
say("SwgPrecheck" in hidden.split(";"),
    "MsiHiddenProperties lists SwgPrecheck (a SERVER holding the code by mistake stays out of the log; got %r)" % hidden)
say(upd.get("SwgPrecheck") == 5 | INSCRIPT | NOIMP | HIDE == 11269
    and "grep -qE '^SwgPrecheck[[:space:]]+11269[[:space:]]' CustomAction.idt" in build,
    "SwgPrecheck: CustomAction.Type %s (want 11269 = JScript 5 + 0x400 + 0x800 + HideTarget, as SwgEnroll) and the build checks it" % upd.get("SwgPrecheck"))
say(upd.get("SwgPrecheckData") == 51 | HIDE == 8243
    and "grep -qE '^SwgPrecheckData[[:space:]]+8243[[:space:]]' CustomAction.idt" in build,
    "SwgPrecheckData: CustomAction.Type %s (want 8243 = 51 + HideTarget, as SwgEnrollData) and the build checks it" % upd.get("SwgPrecheckData"))
sp, sd = seq.get("SwgPrecheck", 0), seq.get("SwgPrecheckData", 0)
say(4000 < sd < sp < seq.get("SwgRollback", 0) < seq.get("SwgRollbackPurge", 0) < seq.get("SwgInstall", 0) < seq.get("SwgEnrollData", 0)
    < seq.get("SwgEnroll", 0) < 6600 < seq.get("RemoveExistingProducts", 0),
    "InstallFiles 4000 < SwgPrecheckData %s < SwgPrecheck %s < SwgRollback %s < SwgRollbackPurge %s < SwgInstall %s < SwgEnroll %s < InstallFinalize 6600 < RemoveExistingProducts %s"
    % (seq.get("SwgPrecheckData"), seq.get("SwgPrecheck"), seq.get("SwgRollback"), seq.get("SwgRollbackPurge"),
       seq.get("SwgInstall"), seq.get("SwgEnroll"), seq.get("RemoveExistingProducts")))
between = (sorted(a for a, n in seq.items() if 4000 < n < sp), sorted(a for a, n in wseq.items() if 4000 < n < wseq.get("SwgPrecheck", 0)))
say(between == (["SwgPrecheckData"], ["SwgPrecheckData"]),
    "nothing but SwgPrecheckData runs between InstallFiles and SwgPrecheck (build / .wxs: %r)" % (between,))
say(all(wseq.get(c) is not None and wseq.get(c) == seq.get(c) for c in PRE),
    "the .wxs and the build agree on the precheck sequence (%r / %r)" % ({c: wseq.get(c) for c in PRE}, {c: seq.get(c) for c in PRE}))
say("grep -qE '^SwgPrecheckData[[:space:]].*%d' InstallExecuteSequence.idt" % sd in build
    and "grep -qE '^SwgPrecheck[[:space:]].*%d' InstallExecuteSequence.idt" % sp in build,
    "build fails unless InstallExecuteSequence.idt has SwgPrecheckData and SwgPrecheck at their sequence")
say(conds.get("SwgPrecheck") == conds.get("SwgPrecheckData") == conds.get("SwgEnroll") == "NOT REMOVE AND ENROLLCODE AND SERVER",
    "SwgPrecheckData / SwgPrecheck run under SwgEnroll's condition (%r)" % conds.get("SwgPrecheck"))
# Whenever SwgEnroll runs, SwgPrecheck ran first: every combination of the properties in the conditions.
names = ["ENROLLCODE", "SERVER", "REMOVE", "Installed", "WIX_UPGRADE_DETECTED", "SwgPriorAgent", "SwgPriorState", "UPGRADINGPRODUCTCODE"]
gap = []
for bits in range(1 << len(names)):
    pp = {n: ("ALL" if n == "REMOVE" else "x") for i, n in enumerate(names) if bits >> i & 1}
    try:
        if evaluate(conds.get("SwgEnroll", "FALSE_NOT_SCHEDULED"), pp) and not (
                evaluate(conds.get("SwgPrecheck", "FALSE_NOT_SCHEDULED"), pp) and evaluate(conds.get("SwgPrecheckData", "FALSE_NOT_SCHEDULED"), pp)):
            gap.append(sorted(pp))
    except ValueError as e:
        gap.append(str(e))
        break
say(not gap, "every case where SwgEnroll runs also runs SwgPrecheckData + SwgPrecheck (%d cases; gaps %r)" % (1 << len(names), gap[:3]))
b2 = {"SwgPriorAgent": "C:\\Program Files\\AI-SWG\\SWG-Agent-Service.exe", "SwgPriorState": STATE,
      "ENROLLCODE": "x", "SERVER": "http://10.0.0.6:8080"}
try:
    b2_sched = [a for a in sorted(set(seq) | set(wseq), key=lambda a: seq.get(a, wseq.get(a, 0)))
                if a.startswith("Swg") and evaluate(conds.get(a, "FALSE_NOT_SCHEDULED"), b2)]
except ValueError as e:
    b2_sched = [str(e)]
say(b2_sched[:2] == ["SwgPrecheckData", "SwgPrecheck"] and "SwgRollback" not in b2_sched and "SwgRollbackPurge" not in b2_sched,
    "B2 (zip agent there, ENROLLCODE + a refused SERVER): SwgPrecheck runs first, no rollback is scheduled (order %r)" % b2_sched)

# Enroll-SWG-Agent.ps1 -CheckServer: the guard only, before anything the enrolment changes; it must
# work on a fresh PC (nothing in C:\\Program Files\\AI-SWG yet: SwgPrecheck runs before SwgInstall).
el = enr.split("\n")


def at(line):
    return el.index(line) if line in el else -1


ecode = "\n".join(l for l in el if not l.lstrip().startswith("#"))
say(re.search(r"^param\(\n  \[string\]\$Code,\n  \[Parameter\(Mandatory = \$true\)\]\n  \[string\]\$Server,\n  \[switch\]\$CheckServer\n\)$", enr, re.M) is not None,
    "Enroll-SWG-Agent.ps1 takes -CheckServer (a switch) next to -Code (refused) and -Server")
i_none = at("if (-not $enrolCode -and -not $CheckServer) {")
say(i_none > 0 and el[i_none + 1].startswith("  throw '") and at("$enrolCode = $env:SWG_ENROLL_CODE") < i_none,
    "Enroll: without -CheckServer an empty code still throws (fail closed); -CheckServer needs no code")
i_blk = at("if ($CheckServer) {")
blk = el[i_blk + 1:i_blk + 4] if i_blk > 0 else []
say(len(blk) == 3 and re.match(r'^  Write-Host ".*Nothing was sent\."$', blk[0]) is not None and blk[1] == "  exit 0" and blk[2] == "}",
    "Enroll -CheckServer block: one Write-Host (nothing was sent), exit 0, nothing else (%r)" % blk)
order = [at("if ($Server -match ':8080') {"), at("$listenerProblem = Get-SWGEnrolListenerProblem -Url $Server"),
         at("if ($listenerProblem) {"), i_blk, at("$dir = 'C:\\Program Files\\AI-SWG'"), at("if (-not (Test-SWGAdmin)) {"),
         at("if (-not (Test-Path $cli)) {"), at("Set-SWGProxyForUserAndMachine | Out-Null"),
         at("$env:SWG_ENROLL_CODE = $enrolCode"), at("  & $cli enroll --server $Server")]
say(all(x > 0 for x in order) and order == sorted(order),
    "Enroll: :8080 refused, listener asked, -CheckServer stops, then agent files, admin, CLI, proxy, code, enrol (lines %r)" % order)
# Code before the block, string literals blanked (a message naming Enroll-SWG-Agent.bat is not a call).
head = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "''", "\n".join(l for l in el[:i_blk] if not l.lstrip().startswith("#"))) if i_blk > 0 else ""
calls = sorted(set(re.findall(r"\b[A-Z][a-z]+-SWG\w*", head)))
touch = re.findall(r"SetEnvironmentVariable|Set-Item|New-Item|Copy-Item|Set-Content|Out-File|Add-Content|Start-Service|"
                   r"Restart-Service|Stop-Service|Set-ItemProperty|New-ItemProperty|\$cli|reg(?:\.exe)? |netsh|\. \(Join-Path", head)
say(bool(head) and calls == ["Get-SWGEnrolListenerProblem"] and not touch,
    "Enroll before -CheckServer stops: no SWG-Agent-Common function (not loaded yet), no file, registry, service, proxy or CLI step (calls %r, writes %r)" % (calls, touch))
say(len(re.findall(r"\$CheckServer\b", ecode)) == 3, "Enroll: $CheckServer is used only in param, the code refusal and its block")
# Review R2 (P4): a refusal at 4003 leaves an installed agent alone only because InstallFiles stages the
# package in INSTALLDIR, which is not the agent's folder (SWG-Agent-Common.ps1 $script:SWGInstallDir,
# where SwgInstall copies it at 4010). Neither folder may be the other or inside it.
dpath = {}


def walk(node, path):
    for dn in node.findall(W + "Directory"):
        nm = dn.get("Name")
        sub = path + [nm] if nm and nm != "SourceDir" else path
        dpath[dn.get("Id")] = (sub, dn)
        walk(dn, sub)


walk(root.find(W + "Product"), [])
chain = []
did = "INSTALLDIR"
for dn in root.iter(W + "Directory"):
    if dn.get("Id") == "INSTALLDIR":
        break
parents = {c.get("Id"): pdn.get("Id") for pdn in root.iter(W + "Directory") for c in pdn.findall(W + "Directory")}
while did:
    chain.append(did)
    did = parents.get(did)
inst_dir = None
if "ProgramFiles64Folder" in chain and "INSTALLDIR" in dpath:
    inst_dir = "C:\\Program Files\\" + "\\".join(dpath["INSTALLDIR"][0])
agent_dir = re.search(r"^\$script:SWGInstallDir = '([^']+)'$", common, re.M)
agent_dir = agent_dir.group(1) if agent_dir else None


def inside(a, b):
    a, b = a.lower().rstrip("\\") + "\\", b.lower().rstrip("\\") + "\\"
    return a.startswith(b) or b.startswith(a)


say(inst_dir is not None and agent_dir is not None and not inside(inst_dir, agent_dir),
    "the MSI stages the package in INSTALLDIR %r, never the agent's folder %r (SWG-Agent-Common.ps1 SWGInstallDir) or inside it" % (inst_dir, agent_dir))

# --- 6. The uninstaller: -PurgeState removes only the state folder; never waits for a key ---------
say(re.search(r"^param\(\s*\[switch\]\$PurgeState,\s*\[switch\]\$NoPause\s*\)", uninst, re.M) is not None,
    "Uninstall-SWG-Agent.ps1 still takes -PurgeState")
purge = re.search(r"^if \(\$PurgeState\) \{\n(.*?)\n\}$", uninst, re.M | re.S)
pb = purge.group(1) if purge else ""
rm = re.findall(r"Remove-Item[^\n]*", pb)
say("Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue" in rm and len(rm) == 2
    and "Remove-Item -LiteralPath $stateParent -Force -ErrorAction SilentlyContinue" in rm,
    "-PurgeState removes $stateDir (recursive) and its parent (never recursive), nothing else: %r" % rm)
# P4: the parent the install created (C:\ProgramData\AI-SWG) goes only when it is empty after the purge.
pe = pb.find("$stateParent = Split-Path -Parent $stateDir")
pl = pb.find("(Split-Path -Leaf $stateParent) -eq 'AI-SWG'")
pc = pb.find("@(Get-ChildItem -LiteralPath $stateParent -Force -ErrorAction SilentlyContinue).Count -eq 0")
pr = pb.find("Remove-Item -LiteralPath $stateParent")
say(-1 < pb.find("Remove-Item -LiteralPath $stateDir") < pe < pl < pr and pl < pc < pr,
    "-PurgeState: after the state folder, its parent only when it is named AI-SWG and empty")
say("Read-Host" not in uninst and "ReadKey" not in uninst and "pause" not in uninst.lower().replace("nopause", ""),
    "Uninstall-SWG-Agent.ps1 never waits for a key (a rollback runs it as SYSTEM, nobody to press one)")
PY
)"
  py_rc=$?
  while IFS= read -r line; do
    case "${line}" in
      "ok: "*) ok "${line#ok: }" ;;
      "FAIL: "*) fail "${line#FAIL: }" ;;
      "") ;;
      *) fail "python3: ${line}" ;;
    esac
  done <<<"${out}"
  if ((py_rc != 0)); then fail "the MSI rollback check exited ${py_rc}"; fi
fi

# --- 7. Frozen baseline: no PAC, enrolment http data :8010, nothing new on :8443 -------------------
if grep -qiE 'AutoConfigURL|\.pac|https://[^ ]*:8010|ApplyPACForCurrentUser|labDirectProxy' "${WXS}" "${MSIB}"; then
  fail "frozen baseline: the MSI names PAC or a TLS :8010"
else
  ok "frozen baseline: the MSI names no PAC and no TLS :8010"
fi

# --- 8. Operators are told; CI runs this test -----------------------------------------------------
# Review R2 (P3): the B2 residual is pinned in the tree like M3's: a valid address with a refused code over
# a script-installed agent still replaces its binaries (SwgInstall 4010 runs before SwgEnroll 4020).
B2_RESIDUAL='still replaces its binaries'
if ((have_docs)); then
  if grep -qF "${B2_RESIDUAL}" "${DOC}" && grep -qF "${B2_RESIDUAL}" "${WXS}"; then
    ok "B2 residual documented in the guide and the .wxs: a valid address with a refused code over a script-installed agent ${B2_RESIDUAL}"
  else
    fail "document the B2 residual ('${B2_RESIDUAL}': valid address + refused code over a script-installed agent) in the guide and the .wxs"
  fi
  # Review R2 (P3): a refused SERVER now fails at SwgPrecheck (often no Rollback.log); the first-install
  # rollback applies when the address passes and a later step fails (for example a revoked code).
  if grep -qF 'fails at `SwgPrecheck`' "${DOC}" && grep -qF '`SwgPrecheck:`' "${DOC}" && grep -qF 'revoked code' "${DOC}" \
    && ! grep -qF 'the `/l*v` log has a `SwgEnroll:` line saying why' "${DOC}"; then
    ok "the guide says a refused SERVER fails at SwgPrecheck (SwgPrecheck: line) and the rollback applies to a later failure (revoked code)"
  else
    fail "docs/ops/windows-agent-mass-deploy.md section 6 must say a refused SERVER fails at \`SwgPrecheck\` (\`SwgPrecheck:\` line), and that the first-install rollback applies when a later step fails (a revoked code)"
  fi
  if grep -qF 'enrolled by this install' "${DOC}" && grep -qF 'enrolled by this install' "${WXS}"; then
    ok "residual documented in the guide and the .wxs: an existing state folder keeps a device enrolled by this install"
  else
    fail "document the residual (state folder already there + a device enrolled by this install) in the guide and the .wxs"
  fi
  if grep -qF 'RemoveExistingProducts' "${DOC}" && ! grep -qiE 'restores the earlier product' "${DOC}"; then
    ok "the guide says why a failed upgrade is not undone (RemoveExistingProducts after InstallFinalize)"
  else
    fail "docs/ops/windows-agent-mass-deploy.md must say a failed upgrade keeps the old product because RemoveExistingProducts runs after InstallFinalize"
  fi
  if grep -qF 'Amastan-Agent-Rollback.log' "${DOC}" && grep -qF 'Amastan-Agent-Rollback.log' "${WXS}"; then
    ok "the mass-deploy guide and the .wxs name the rollback log (C:\\Windows\\Logs\\Amastan-Agent-Rollback.log)"
  else
    fail "docs/ops/windows-agent-mass-deploy.md and the .wxs must name C:\\Windows\\Logs\\Amastan-Agent-Rollback.log"
  fi
else
  printf 'SKIP: docs leg (public copy carries no private docs (docs/release-notes/); the CTO runs it on the private tree)\n'
  if grep -qF "${B2_RESIDUAL}" "${WXS}"; then
    ok "B2 residual documented in the .wxs: a valid address with a refused code over a script-installed agent ${B2_RESIDUAL}"
  else
    fail "document the B2 residual ('${B2_RESIDUAL}') in the .wxs"
  fi
  if grep -qF 'enrolled by this install' "${WXS}"; then
    ok "residual documented in the .wxs: an existing state folder keeps a device enrolled by this install"
  else
    fail "document the residual (state folder already there + a device enrolled by this install) in the .wxs"
  fi
  if grep -qF 'Amastan-Agent-Rollback.log' "${WXS}"; then
    ok "the .wxs names the rollback log (C:\\Windows\\Logs\\Amastan-Agent-Rollback.log)"
  else
    fail "the .wxs must name C:\\Windows\\Logs\\Amastan-Agent-Rollback.log"
  fi
fi
if grep -qF 'run: bash tests/pilot/test_swg_agent_msi_rollback.sh' "${WF}"; then
  ok "CI runs tests/pilot/test_swg_agent_msi_rollback.sh"
else
  fail "add 'run: bash tests/pilot/test_swg_agent_msi_rollback.sh' to the pilot-connect job"
fi

# --- 9. W7 AS-10 (design E24): a rolled-back install leaves no activity spool and no trace session ------
# Both rollback rows (SwgRollback without -PurgeState, SwgRollbackPurge with it) and msiexec /x
# (SwgUninstall) run Uninstall-SWG-Agent.ps1, so the rule holds when that script stops the session and
# deletes the spool on both of its paths, outside if ($PurgeState). No new custom action, no new binary:
# the MSI keeps the actions and the one JScript it had on 7bf1419ff. An upgrade never runs the
# uninstaller (sections 1 and 5): the running agent keeps its spool and session (design E23).
if ! command -v python3 >/dev/null 2>&1; then
  fail "python3 is needed for section 9 (a check that cannot run must fail)"
else
  out9="$(python3 -I - "${WXS}" "${UNINST}" 2>&1 <<'PY'
import re
import sys
import xml.etree.ElementTree as ET

W = "{http://schemas.microsoft.com/wix/2006/wi}"
wxs_text = open(sys.argv[1], encoding="utf-8").read()
root = ET.fromstring(wxs_text)
lines = open(sys.argv[2], encoding="utf-8").read().split("\n")


def say(good, msg):
    print(("ok: " if good else "FAIL: ") + msg)


cas = {ca.get("Id"): ca for ca in root.iter(W + "CustomAction")}
bins = sorted(b.get("Id") for b in root.iter(W + "Binary"))
say(sorted(cas) == sorted(["SetPsPath", "SetCmdPath", "SwgInstall", "SwgEnrollData", "SwgEnroll", "SwgPrecheckData",
                           "SwgPrecheck", "SwgUninstall", "SwgRollback", "SwgRollbackPurge"]) and bins == ["SwgEnrollJs"],
    "no new custom action and no new binary in the MSI (actions %s, binaries %s)" % (sorted(cas), bins))
for cid in ("SwgRollback", "SwgRollbackPurge", "SwgUninstall"):
    cmd = (cas[cid].get("ExeCommand") or "") if cid in cas else ""
    say('-File "[INSTALLDIR]Uninstall-SWG-Agent.ps1"' in cmd, "%s runs Uninstall-SWG-Agent.ps1" % cid)


def at(pred):
    hits = [i for i, ln in enumerate(lines) if pred(ln)]
    return hits[0] if len(hits) == 1 else None


purge = at(lambda ln: ln == "if ($PurgeState) {")
stop = at(lambda ln: ln == "$stopRc = Invoke-SWGLogman -LogmanArgs @('stop', $activitySession, '-ets')")
spool = at(lambda ln: ln == "foreach ($spool in $activitySpool) {")
say(None not in (purge, stop, spool) and stop < purge and spool < purge,
    "the uninstaller stops the trace session and deletes the spool at top level, before if ($PurgeState), so "
    "SwgRollback (no -PurgeState) leaves neither (stop=%s spool=%s purge=%s)" % (stop, spool, purge))
comments = "\n".join(re.findall(r"<!--(.*?)-->", wxs_text, re.S))
say("Amastan-Activity" in comments and "activity spool" in comments,
    "the .wxs rollback notes say every rollback row removes the activity spool and stops Amastan-Activity")
PY
)"
  py9_rc=$?
  while IFS= read -r line; do
    case "${line}" in
      "ok: "*) ok "${line#ok: }" ;;
      "FAIL: "*) fail "${line#FAIL: }" ;;
      "") ;;
      *) fail "python3: ${line}" ;;
    esac
  done <<<"${out9}"
  if ((py9_rc != 0)); then fail "section 9 check exited ${py9_rc}"; fi
fi

if ((failures > 0)); then
  printf 'test_swg_agent_msi_rollback: %d failure(s)\n' "${failures}"
  exit 1
fi
echo "test_swg_agent_msi_rollback: OK"
