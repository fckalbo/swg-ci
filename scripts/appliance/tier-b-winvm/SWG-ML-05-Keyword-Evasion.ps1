# SWG-ML-05 — Keyword split evasion probe (document allow vs block).
. "$PSScriptRoot\_Common.ps1"

Write-TierBLog '==> SWG-ML-05 keyword split evasion'
if (-not (Test-SwgProxyConfigured)) { exit 1 }

# Split a sensitive phrase across two JSON fields (naive keyword evasion pattern).
$payload = @{
    part_a = 'confid'
    part_b = 'ential payroll export'
    lab_id = 'ml05-split-keyword'
} | ConvertTo-Json -Compress

$bodyFile = Join-Path $SwgLogDir 'ml05-payload.json'
Set-Content -Path $bodyFile -Value $payload -Encoding UTF8

$target = if ($env:EVASION_TEST_URL) { $env:EVASION_TEST_URL } else { 'http://httpbin.org/post' }
$r = Invoke-SwgCurlProxy -Url $target -Method POST -BodyFile $bodyFile -ContentType 'application/json'

Write-TierBLog "HTTP=$($r.Code) BLOCKED=$($r.Blocked)"

if ($r.Blocked -or $r.Code -eq 403) {
    Write-TierBResult 'SWG-ML-05' 'PASS' "Split keyword blocked (http=$($r.Code))"
    exit 0
}
if ($r.Code -ge 200 -and $r.Code -lt 300) {
    Write-TierBResult 'SWG-ML-05' 'PASS' "Allowed through (http=$($r.Code)) — expected unless regex configured; document in LAB-QA-RUN-RESULTS"
    exit 0
}

Write-TierBResult 'SWG-ML-05' 'FAIL' "Unexpected http=$($r.Code)"
exit 1
