# SWG-POL-09 — Goblin RBI browser isolation (automated curl + manual browser step).
. "$PSScriptRoot\_Common.ps1"

Write-TierBLog '==> SWG-POL-09 Goblin RBI'
if (-not (Test-SwgProxyConfigured)) { exit 1 }

$risky = if ($env:RBI_TEST_URL) { $env:RBI_TEST_URL } else { 'http://malware.wicar.org/testfile.htm' }
$r = Invoke-SwgCurlProxy -Url $risky

Write-TierBLog "Probe $risky => HTTP=$($r.Code) BLOCKED=$($r.Blocked)"

if ($r.Blocked -or $r.Code -eq 403) {
    Write-TierBResult 'SWG-POL-09' 'MANUAL' "Proxy blocked/isolated via policy (http=$($r.Code)) — confirm Goblin RBI session in browser if enabled"
} elseif ($r.Code -ge 200 -and $r.Code -lt 400) {
    Write-TierBResult 'SWG-POL-09' 'MANUAL' "Request passed proxy (http=$($r.Code)) — open browser and confirm Goblin isolation spawns"
} else {
    Write-TierBResult 'SWG-POL-09' 'WARN' "Inconclusive http=$($r.Code)"
}

Write-Host ''
Write-Host '--- MANUAL STEP (required for sign-off) ---'
Write-Host "1. Open Edge/Chrome on this VM (system proxy should be $SwgProxy)."
Write-Host "2. Browse: $risky"
Write-Host '3. PASS if Goblin/isolated browser workspace opens OR SWG block page appears (not silent pass-through when RBI expected).'
Write-Host "4. Optional: follow the Goblin hop link from the block/isolation page (lab exposes hop on the data-plane IP)."
Write-Host '5. Record PASS/FAIL in tier-b-results.tsv after visual check.'
Write-Host ''

$open = Read-Host 'Open risky URL in default browser now? [Y/n]'
if ($open -ne 'n' -and $open -ne 'N') {
    $edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
    if (-not (Test-Path $edge)) { $edge = Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe' }
    if (Test-Path $edge) {
        Start-Process -FilePath $edge -ArgumentList $risky
        Write-TierBLog 'Launched Edge for manual RBI verification'
    } else {
        Write-TierBLog 'WARN: Edge not found — run Fix-WinVM-Browser-Security.ps1 or use curl result above'
        Write-Host "Workaround: curl.exe -x $SwgProxy $risky"
    }
}

exit 0