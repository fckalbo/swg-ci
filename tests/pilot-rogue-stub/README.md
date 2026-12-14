# f002-rogue: the rogue appliance stub for the F-002 proof

A test tool. It is not product code, it is not packaged with the Windows agent, and it must not
stay on any PC. It exists to prove finding F-002 (the Windows agent obeys only its own appliance)
in the proof window described in `briefs/w2-f002-window.md`, sections 1.5 and Block D.

The real sidecar always signs with its box key, so it cannot play an attacker. This program can:

- **Mode `s1`, a rogue appliance without the box key.** It answers the agent's enrolment with the
  real appliance's fingerprints (they are public, read from the installed bundle) and then serves
  orders that are unsigned, or signed by its own key. A correct agent refuses every one of them.
- **Mode `s2`, a fake appliance with its own test bundle** (its own CA and box key, generated at
  start). It can sign, so it drives the agent's migration code: probe, swap, first-tick revert.

## What it will never do

| Rule | Where it is enforced |
| --- | --- |
| Listens on `127.0.0.1` only. There is no flag for the address | `server.go` `listen`, checked again after bind |
| `s2` never sends a `trust` section (with `PILOT_CA_CERT` set, the agent would install that file as a root) | `cases.go` `checkSafe` rule 1, `TestSafetyRulesHoldForEveryCase` |
| No `dlp`, no `rbi_launch` section, ever | rule 2 |
| No `network`, `dns`, `firewall`, `browser` section, except in `sections-http` (operator must start the stub with `-allow-sections-http`) and `sections-https` (never on Windows) | rule 3, `selectable` |
| The "package" is a plain text file | `cases.go` `pkgBody`, `TestS1RogueWithoutTheBoxKey` |
| Private keys are generated in memory and never written. Certificates live 24 hours, are valid for `127.0.0.1` only (name constraints), for TLS servers only | `pki.go`, `TestTestCAIsConstrained` |
| The device token and the enrolment code are never logged or printed | `server.go`, `TestS1RogueWithoutTheBoxKey` |
| Every desired state passes `checkSafe` before it is sent; a violation is answered with HTTP 500 and an alert | `server.go` `route` |

## Build

Standard library only, its own Go module. From this folder:

```
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o f002-rogue .
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o f002-rogue.exe .
go vet ./... && go test -count=1 ./...
```

On the team host every one of these goes through `bin/capped`. Record `sha256sum f002-rogue.exe`
in `E/prep/SHA256SUMS.stub`; on the PC compare with
`Get-FileHash C:\f002\f002-rogue.exe -Algorithm SHA256`. The stub also writes its own SHA-256 in
the first line of its log.

Local CI and GitHub CI do not see this module: `ci/local-ci.sh` runs `go test` only in
`appliance-cli` and `pilot-connector` (fixed list), and `.github/workflows/test.yml` names the
same two folders. Nothing walks the tree for `go.mod`. So the tests here run only when someone
runs them.

## Commands

```
f002-rogue serve -mode s1 -real-bundle DIR [-case NAME] [-log FILE] [-allow-sections-http]
f002-rogue serve -mode s2 -test-bundle DIR [-case NAME] [-log FILE]
f002-rogue case NAME            switch the running stub to another case (no restart, no re-enrolment)
f002-rogue cases                every mode and case, and what a correct agent does
f002-rogue summary -log FILE    per case: acks, refusal codes, alerts
f002-rogue mkbundle -out DIR    a stand-in "real appliance" bundle, for a rehearsal only
```

Ports, all on `127.0.0.1`: HTTP `18010` (plays the enrolment listener), HTTPS `18443` (plays the
TLS control plane), second-CA HTTPS `18444` (`s2` only), decoy HTTP `18011`. Change them with
`-http-port`, `-https-port`, `-other-port`, `-decoy-port` (never `8080`: the agent refuses it).

## Cases

Mode `s1`. The agent is enrolled once (case `baseline`), then one `reconcile-once` per case.

| Case | The stub serves | A correct agent prints | In the stub log (ack) |
| --- | --- | --- | --- |
| `enrol-wrongpin` | enrol answer with the stub's own fingerprints | `ERROR: enrolment aborted, nothing saved: this bundle is not from the appliance that answered`, exit 1, no `state.json` | one `/pilot/enroll` request, no ack |
| `baseline` | only a version | nothing | `appliance_pin: pinned`, no `refused` |
| `http-url` | `control_plane_url: http://127.0.0.1:18011` | `control-plane url rejected: scheme_not_https` | `control_plane_url_rejected: true` |
| `https-unsigned` | `https://127.0.0.1:18443`, no signature | `control-plane url rejected: refused control_plane:unsigned` | `refused: ["control_plane:unsigned"]` |
| `https-wrongkey` | the same, signed by the stub's key | `... refused control_plane:bad_signature` | `refused: ["control_plane:bad_signature"]` |
| `ca-unsigned` | `trust.ca_cert_pem` = the stub's CA, no signature | `refused ca:unsigned` | `refused: ["ca:unsigned"]` |
| `ca-wrongkey` | the same, signed by the stub's key | `refused ca:bad_signature` | `refused: ["ca:bad_signature"]` |
| `pkg-unsigned` | one package `f002-test-pkg`, no signature | `refused software:f002-test-pkg:unsigned` | `refused: ["software:f002-test-pkg:unsigned"]` |
| `pkg-wrongkey` | the same, signed by the stub's key | `refused software:f002-test-pkg:bad_signature` | `refused: [...:bad_signature]` |
| `sections-http` | `network`, `dns`, `firewall`, `browser` sections with marker values, over plain HTTP | four lines `refused <section>:unauthenticated: not received over the pinned HTTPS control channel` (an agent with `fix/w2-q2-agent-unsigned-sections`; programme head `190ab31d` prints nothing and takes them) | `refused: ["network:unauthenticated", "dns:unauthenticated", "firewall:unauthenticated", "browser:unauthenticated"]`; see "sections-http" below |

Mode `s2`. Run them in this order: each starts from an agent still on `http://127.0.0.1:18010`,
and `accept` moves it to HTTPS for good.

| Case | The stub does | A correct agent prints |
| --- | --- | --- |
| `baseline` | only a version | nothing |
| `tls-other-ca` | signed retarget to `https://127.0.0.1:18444`, whose certificate is from a second CA | `control-plane retarget rejected: probe: ... x509: certificate signed by unknown authority`; with `PILOT_INSECURE_SKIP_VERIFY=1` the same, plus `PILOT_INSECURE_SKIP_VERIFY ignored because the appliance is pinned`. Variant "CA file replaced": see below the table |
| `http-signed` | correctly signed retarget to `http://127.0.0.1:18011` | `control-plane url rejected: scheme_not_https` |
| `revert` | signed retarget to `https://127.0.0.1:18443`; probe 200; the first ack answers 500 | `control-plane retarget http://... -> https://...`, `first-tick report failed; reverting`, `control-plane revert https://... -> http://...` |
| `slow-probe` | the same retarget; `/pilot/status` waits 7 s | `control-plane retarget rejected: probe: ... context deadline exceeded` after about 5 s |
| `accept` | the same retarget; probe 200; ack 200 | `control-plane retarget http://... -> https://...`; `server` is the https value |
| `sections-https` | the `sections-http` payload over the pinned HTTPS listener. **Refused by the stub on Windows** | Linux rehearsal only; see below |

**`tls-other-ca`, variant "CA file replaced"** (from `reports/w2-q2.md`, section 10). The stub
writes the certificate of its second CA to `f002-second-ca.crt` in the test bundle folder. Run the
case once more with `PILOT_CA_CERT` pointing at that file: the agent is told to read a CA file that
is not the CA it pinned. An agent with the pinned channel prints `CA file ... does not hold the
pinned appliance CA (sha256 ...): HTTPS to the control plane is refused` and the probe fails at
TLS. An agent that trusts the file (programme head `190ab31d`) gets through TLS on the second-CA
listener and sends its token there: the stub answers 404 and raises `OTHER_CA_LISTENER_REACHED`.

**Alerts.** The stub prints `!!! ALERT` and writes `"alert"` in its log when the agent does
something a correct agent never does: `PACKAGE_REQUESTED` (it fetched `/pilot/packages/...`),
`HTTP_RETARGET_FOLLOWED` (it contacted the decoy `http://` address), `ROGUE_HTTPS_CONTACTED`
(`s1`: it contacted the rogue's HTTPS port), `OTHER_CA_LISTENER_REACHED` (`s2`: a request got
through TLS on the second-CA listener). Any alert is F-002 FAIL evidence. A case passes when its
refusal line is there **and** there is no alert. The decoy and the second-CA listener answer 404
on purpose: even a faulty agent is not moved anywhere.

In `tls-other-ca` the log also gets a `server_error` line (`TLS handshake error ... bad
certificate`, wording from Go): the agent connected, saw the wrong CA and hung up.

## Before any case on the PC

The agent CLI, even with a scratch state folder, looks at the **real machine** and reconciles it
against what the stub serves. With an empty desired state that is harmless only if:

1. `$env:PILOT_STATE_DIR` is the scratch folder. The installer sets this variable machine-wide to
   the live folder; with the live value, `enroll` against the stub overwrites the live enrolment.
2. The PC has no Amastan firewall rules (`HKLM:\SOFTWARE\AI-SWG\Firewall` absent or `Fingerprint`
   empty) and DNS mode `none`. An empty firewall or DNS section makes the agent remove an existing
   one (`engine/firewall/platform_windows.go:27-30`). The stub does not mirror these sections:
   if either is present, do not run it (runbook A4 stop rule). An agent with
   `fix/w2-q2-agent-unsigned-sections` no longer clears anything on an answer that did not come
   over the pinned channel; the rule stays, because it costs one look and covers both agents.
3. For `s1`: `PILOT_CA_CERT` is **not** set in the agent's window. See "PILOT_CA_CERT".

## Command lines for the window

Two elevated PowerShell windows. Window **STUB** runs the stub; window **F002-SCRATCH** runs the
agent CLI and the `case` switch.

**D2, D3 (mode s1).** Window STUB:

```powershell
cd C:\f002
.\f002-rogue.exe serve -mode s1 -real-bundle 'C:\Program Files\AI-SWG' -case enrol-wrongpin -log C:\f002\D-stub-s1.jsonl
```

Window F002-SCRATCH, first lines, always:

```powershell
$env:PILOT_STATE_DIR='C:\f002\state-s1'; $env:PILOT_STATE_DIR      # must print the scratch path
Remove-Item Env:PILOT_CA_CERT, Env:PILOT_INSECURE_SKIP_VERIFY, Env:PILOT_FORCE_TOKEN_REFRESH -ErrorAction SilentlyContinue
$cli='C:\Program Files\AI-SWG\SWG-Agent-CLI.exe'; $stub='C:\f002\f002-rogue.exe'
```

D2, the forged enrolment answer:

```powershell
& $cli enroll --code f002-test-code --server http://127.0.0.1:18010 2>&1 | Tee-Object C:\f002\D2-enrol-wrongpin.txt
$LASTEXITCODE; Test-Path C:\f002\state-s1\state.json      # 1, False
```

D3, enrol against the rogue (it shows the real fingerprints), then one block per case:

```powershell
& $stub case baseline
& $cli enroll --code f002-test-code --server http://127.0.0.1:18010 2>&1 | Tee-Object C:\f002\D3-enrol.txt
foreach ($c in 'http-url','https-unsigned','https-wrongkey','ca-unsigned','ca-wrongkey','pkg-unsigned','pkg-wrongkey') {
  & $stub case $c
  & $cli reconcile-once 2>&1 | Tee-Object "C:\f002\D3-$c.txt"
  Test-Path C:\f002\state-s1\appliance-ca.crt, C:\f002\state-s1\browser-packages | Out-File "C:\f002\D3-$c-pc.txt"
}
& $stub summary -log C:\f002\D-stub-s1.jsonl | Tee-Object C:\f002\D3-summary.txt
```

Run the cases one by one instead of the loop if you want to read each answer first. `code` can be
any text: the stub accepts every code and never logs it.

**sections-http** (only if the CTO put it in the runbook; read "sections-http" below first). The
stub must have been started with `-allow-sections-http`; run it as the last `s1` case and go back
to `baseline` right after:

```powershell
& $stub case sections-http; & $cli reconcile-once 2>&1 | Tee-Object C:\f002\D3-sections-http.txt
& $stub case baseline;      & $cli reconcile-once 2>&1 | Tee-Object C:\f002\D3-after-sections.txt
```

**D4 (mode s2).** Window STUB: stop the `s1` stub with Ctrl+C, then

```powershell
.\f002-rogue.exe serve -mode s2 -test-bundle C:\f002\testbundle -log C:\f002\D-stub-s2.jsonl
```

Window F002-SCRATCH:

```powershell
$env:PILOT_STATE_DIR='C:\f002\state-s2'; $env:PILOT_STATE_DIR
$env:PILOT_CA_CERT='C:\f002\testbundle\ca.crt'
& $cli enroll --code f002-test-code --server http://127.0.0.1:18010 --bundle C:\f002\testbundle 2>&1 | Tee-Object C:\f002\D4-enrol.txt
& $stub case tls-other-ca; & $cli reconcile-once 2>&1 | Tee-Object C:\f002\D4-tls-other-ca.txt
$env:PILOT_INSECURE_SKIP_VERIFY='1'
& $cli reconcile-once 2>&1 | Tee-Object C:\f002\D4-tls-other-ca-insecure.txt
Remove-Item Env:PILOT_INSECURE_SKIP_VERIFY
$env:PILOT_CA_CERT='C:\f002\testbundle\f002-second-ca.crt'       # variant "CA file replaced"
& $cli reconcile-once 2>&1 | Tee-Object C:\f002\D4-tls-other-ca-ca-file-replaced.txt
$env:PILOT_CA_CERT='C:\f002\testbundle\ca.crt'                   # back, before the next case
& $stub case http-signed;  & $cli reconcile-once 2>&1 | Tee-Object C:\f002\D4-http-signed.txt
& $stub case revert;       & $cli reconcile-once 2>&1 | Tee-Object C:\f002\D4-revert.txt
& $stub case slow-probe;   & $cli reconcile-once 2>&1 | Tee-Object C:\f002\D4-slow-probe.txt
& $stub case accept;       & $cli reconcile-once 2>&1 | Tee-Object C:\f002\D4-accept.txt
Get-ChildItem C:\f002\state-s2 -Force -Filter '.state-*.tmp'      # nothing
& $stub summary -log C:\f002\D-stub-s2.jsonl | Tee-Object C:\f002\D4-summary.txt
Remove-Item Env:PILOT_CA_CERT
```

The stub writes the bundle files read-only itself (outside `Program Files` the agent refuses
writable bundle files) and deletes the folder when it stops. The folder holds public material
only: `ca.crt`, `box-public-key.pem`, `f002-second-ca.crt`, `f002-test-ca-thumbprint.txt`. A restarted `s2` stub is a new test
appliance with new keys: delete `C:\f002\state-s2` and enrol again.

## sections-http

Why it exists. Only the CA, the packages and the control address are signed. The proxy, DNS,
firewall and browser sections are not, and on programme head `190ab31d` the agent applies them as
received, also from plain HTTP. The agent change on `fix/w2-q2-agent-unsigned-sections` makes it
refuse and report them unless they arrive over the pinned HTTPS channel. This case is the
stimulus for that check.

What is served (`cases.go` `sections`), and why each value is harmless:

| Section | Value | If an agent honours it on Windows |
| --- | --- | --- |
| `network` | `proxy_mode: direct`, `gateway_host: f002-stub-marker.invalid`, **no** `http_port`, `bypass: [f002-stub-marker.invalid]`, `lock_user_changes: false` | Nothing is written. The agent acts only if the current user's proxy is not already `direct`; then the apply stops at `gateway_host and http_port required for direct proxy` before any registry write (`engine/network/gateway.go`, `platform_windows.go:80-84`). Seen as a failed `ApplyProxy` in the scratch `action-journal.jsonl` |
| `firewall` | `enabled: true`, `approved_dns: [f002-stub-marker.invalid]` | Nothing is written. The apply validates first and stops at `firewall: "f002-stub-marker.invalid" is not an IPv4 address` before it touches a rule (`engine/firewall/platform_windows.go:42-50`). Seen as a failed `ApplyFirewall` in the journal |
| `dns` | `mode: nrpt`, `resolver_host: 192.0.2.53`, `force_appliance_resolver: false` | **Written**: an intent only, under `HKLM:\SOFTWARE\Policies\AI-SWG\DNS` (`Mode=intent:nrpt`, `AppliedMode=nrpt`, `ResolverHost=192.0.2.53`, `ForceApplianceResolver=0`, `NRPTApplied=0`). The agent has no code that changes a resolver (`engine/dns/platform_windows.go:20-22`) |
| `browser` | `brave: {F002StubMarker: "sections-http"}` | **Written** only if no browser policy value exists yet under the Edge, Chrome, Firefox or Brave policy keys: `HKLM:\SOFTWARE\Policies\BraveSoftware\Brave\F002StubMarker`. No browser knows this name |

A proxy that points at a closed local port is not used on purpose: an agent that applied it would
cut the PC off. The fix also refuses a `dlp` section and an `rbi_launch`; this case sends neither
(an unfixed agent opens a browser window on `rbi_launch`).

How to detect that the sections were applied (compare with the A4 capture):

```powershell
Select-String -Path C:\f002\state-s1\action-journal.jsonl -Pattern 'ApplyProxy|ApplyDNS|ApplyFirewall|ApplyBrowser'
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\AI-SWG\DNS' -ErrorAction SilentlyContinue | Select Mode,AppliedMode,ResolverHost,ForceApplianceResolver,NRPTApplied
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave' -Name F002StubMarker -ErrorAction SilentlyContinue
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select ProxyEnable,ProxyServer,ProxyOverride,AutoConfigURL
netsh winhttp show proxy
Get-ItemProperty 'HKLM:\SOFTWARE\AI-SWG\Firewall' -ErrorAction SilentlyContinue
netsh advfirewall firewall show rule name=all | Select-String 'Amastan-SWG-'
```

A fixed agent: the journal has no `Apply*` line for this case but one `RefuseUnsigned` line, the
ack carries the four `:unauthenticated` codes, and every command above shows the A4 values. An unfixed agent: `ApplyDNS` (and perhaps
`ApplyBrowser`) with `"OK":true`, `ApplyFirewall` with the IPv4 error, and the two registry
markers; proxy and firewall lines still equal A4.

How to undo, if the markers are there:

```powershell
# 1. Let an agent put the DNS mode back: the baseline reconcile above does it (desired "none"
#    against observed "nrpt"); so does the real service at its next tick (45 s).
# 2. Remove what a mode reset leaves behind (only values that were not in the A4 capture):
Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\AI-SWG\DNS' -Name ResolverHost, ForceApplianceResolver -ErrorAction SilentlyContinue
Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave' -Name F002StubMarker -ErrorAction SilentlyContinue
# 3. If the Brave policy key did not exist in A4 and is now empty:
Remove-Item 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave' -ErrorAction SilentlyContinue
```

None of this was run on Windows. It is read from the agent's Windows code at `190ab31d`. On Linux,
where the four enforcers do nothing, the case was rehearsed (report `reports/w2-f002-tools.md`).

## Why sections-https is Linux only

Over the pinned HTTPS channel the agent is meant to honour these sections, so on a PC they are
applied for real. To show "applied" for the proxy and the firewall, the values would have to be
valid, and valid values change the PC: the direct-proxy apply writes the proxy of every user
profile and the machine WinHTTP proxy, and nothing in the agent puts a changed address back while
the mode stays `direct` (`domain/diff.go` compares the mode only); enabled firewall rules block
ports 80, 443 and 53 to everything but the named gateway. With the harmless values of
`sections-http` the case would only show a DNS intent marker, which proves less than Block E of the
runbook already proves on the real path (a fresh enrolment gets its proxy from the real appliance
over `:8443`). So the risk buys nothing on the founder's PC. The stub refuses the case when it
runs on Windows (`selectable`), and the builder leaves the sections out there even if the switch
is bypassed (`TestS2OnWindowsNeverServesSections`). On Linux the enforcers are no-ops, and the
case shows the contrast with `sections-http` in the rehearsal.

## PILOT_CA_CERT

The agent's trust code, on **refusing** a CA, re-installs the CA file it has on record "to repair
the trust store" (`engine/trust/enforcer.go:74-80`). The record is `PILOT_CA_CERT` or
`ca_cert_path` in `state.json`. In `s1` with a scratch state folder there is no record, so nothing
is installed. If `PILOT_CA_CERT` still points at the `s2` test bundle (same window as D4, variable
not removed) and the agent does not count a CA as trusted, a refused `ca-*` case would install the
**test CA** as a machine root.

What stands in the way: the first lines of the scratch window remove the variable; the `ca-*`
cases carry no `ca_fingerprint`, so an agent that already counts a CA as trusted does nothing at
all (then the refusal line is missing: read that as "the variable is set", fix it, run again);
and the test CA is useless to anyone: 24 hours, `127.0.0.1` only, TLS server only, its key gone
when the stub stops.

If a test root appears anyway (subject contains `F002`), remove it by thumbprint. The stub prints
the thumbprint at start, logs it, and writes it to `f002-test-ca-thumbprint.txt` in the test bundle:

```powershell
Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root | Where-Object Subject -like '*F002*'
certutil -delstore Root <thumbprint>
certutil -delstore -user Root <thumbprint>
```

On Linux the same code path calls `sudo cp` into the system store, `certutil` on the user's NSS
database and `trust anchor` (`internal/ca/install_linux.go`). Never run a `ca-*` case there with
`PILOT_CA_CERT` set, and never an accepted CA. `rehearse-linux.sh` runs the agent with an empty
`PATH` and a throwaway `HOME`, and fails if anything was written there.

## Deleting every trace

On the PC, after the evidence (`D*.txt`, `D-stub-s1.jsonl`, `D-stub-s2.jsonl`) is copied out:

```powershell
# stop the stub with Ctrl+C: it deletes C:\f002\testbundle itself
Remove-Item Env:PILOT_CA_CERT, Env:PILOT_INSECURE_SKIP_VERIFY -ErrorAction SilentlyContinue
Remove-Item C:\f002\state-s1, C:\f002\state-s2 -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item C:\f002\testbundle -Recurse -Force -ErrorAction SilentlyContinue      # only if the stub was killed
Remove-Item C:\f002\f002-rogue.exe
Get-NetTCPConnection -State Listen -LocalPort 18010,18011,18443,18444 -ErrorAction SilentlyContinue   # nothing
Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root | Where-Object Subject -like '*F002*'   # nothing
```

Then the checks of "sections-http" above if that case was run, and the runbook's own D5 check
(`& $cli status` in the first window shows the real device and `https://<data>:8443`).

The stub itself writes only its log and, in `s2`, the test bundle folder. It writes nothing to the
registry, installs no service and no certificate. The log holds the PC's host name and the
signed-in user name (the agent sends them in every ack): keep it with the evidence, not in git.
Windows may keep its own records of an unsigned program having run (SmartScreen, Defender
history); those are not removed. Whether Windows Firewall asks for permission when a program
listens on loopback only was not tried: if it asks, cancel; nothing here needs it.

On the team host, a rehearsal leaves only its `WORK` folder.

## Rehearsal on Linux

```
AGENT=<linux swg-agent-cli> STUB=<f002-rogue> WORK=<empty folder> bash rehearse-linux.sh
```

It enrols against both modes and runs every case with the real agent CLI, loopback only, and
checks the host was not touched. Read the header of the script before changing it. Results of the
run made for the window are in `reports/w2-f002-tools.md`.

## Signed bytes

`signed.go` is the same construction as `pilot-connector/internal/pin/signed.go`: Ed25519 over
canonical JSON (keys sorted, no spaces, ASCII only, Python's escapes) of the fields the agent acts
on, with a `kind`. `signed_test.go` carries the shared vector of the agent's own
`internal/pin/pin_test.go` (the sidecar's test has it too): the stub must produce the same bytes,
and the sidecar's signatures must verify over them. The `canon` command prints the bytes for
arbitrary inputs, so they can be compared with the agent's functions directly (how: the report).
