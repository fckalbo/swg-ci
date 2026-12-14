# Run all WinVM Tier B manual scripts in order.
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
Write-Host "==> SWG Tier B WinVM pack ($here)"

@(
    'SWG-ML-01-DLP-Upload.ps1',
    'SWG-ML-05-Keyword-Evasion.ps1',
    'SWG-POL-09-Goblin-RBI.ps1'
) | ForEach-Object {
    $script = Join-Path $here $_
    if (-not (Test-Path $script)) {
        Write-Host "SKIP missing $_"
        return
    }
    Write-Host "`n======== $_ ========"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script
}

Write-Host "`nResults log: $(Join-Path $here 'tier-b-results.tsv')"
Write-Host 'Done.'
