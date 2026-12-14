# SWG-ML-01 — PAN/SSN regex DLP upload probe (fake test data only).
# Run on WinVM01 as Administrateur. Requires system proxy 192.168.122.79:80.
. "$PSScriptRoot\_Common.ps1"

Write-TierBLog '==> SWG-ML-01 DLP upload probe'
if (-not (Test-SwgProxyConfigured)) { exit 1 }

$payload = @{
    note = 'lab-dlp-test-fake-data-only'
    pan  = '4532-1234-5678-9010'
    ssn  = '123-45-6789'
    name = 'Test User Lab QA'
    pad  = ('x' * 65536)
} | ConvertTo-Json -Compress

$bodyFile = Join-Path $SwgLogDir 'ml01-payload.json'
Set-Content -Path $bodyFile -Value $payload -Encoding UTF8

$target = if ($env:DLP_TEST_URL) { $env:DLP_TEST_URL } else { 'http://httpbin.org/post' }
$r = Invoke-SwgCurlProxy -Url $target -Method POST -BodyFile $bodyFile -ContentType 'application/json'

Write-TierBLog "HTTP=$($r.Code) BLOCKED=$($r.Blocked) target=$target"

if ($r.Blocked -or $r.Code -eq 403) {
    Write-TierBResult 'SWG-ML-01' 'PASS' "Upload blocked or policy hit (http=$($r.Code))"
    exit 0
}
if ($r.Code -ge 200 -and $r.Code -lt 300) {
    Write-TierBResult 'SWG-ML-01' 'MANUAL' "Upload reached destination (http=$($r.Code)) — verify sidecar/Wasm DLP logs on appliance; may PASS if policy allows"
    Write-TierBLog 'Check appliance: docker logs swg-project-envoy-a-1 --tail 50'
    exit 0
}

Write-TierBResult 'SWG-ML-01' 'FAIL' "Unexpected response http=$($r.Code) raw=$($r.Raw)"
exit 1
