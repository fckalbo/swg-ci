# Fix WinVM01 "Internet security settings prevented files from being opened" for lab QA.
# Run once as Administrateur in PowerShell (Admin optional but recommended).
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

Write-Host '==> SWG lab: relax Internet zone + trusted sites for browser/POL-09'

$trustedHosts = @(
    '192.168.122.79',
    '192.168.122.78',
    '192.168.122.10',
    '192.168.122.11',
    'example.com',
    'httpbin.org'
)

# Trusted Sites zone = 2
$zoneMap = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMapKey\Domains'
foreach ($host in $trustedHosts) {
    $key = Join-Path $zoneMap $host
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name 'http' -Value 2 -Type DWord -Force
    Set-ItemProperty -Path $key -Name 'https' -Value 2 -Type DWord -Force
    Write-Host "  Trusted site: $host"
}

# Local intranet: entire lab subnet (Zone 1)
$rangeKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMapKey\Ranges\Range192'
New-Item -Path $rangeKey -Force | Out-Null
Set-ItemProperty -Path $rangeKey -Name ':Range' -Value '192.168.122.*' -Force
Set-ItemProperty -Path $rangeKey -Name 'http' -Value 1 -Type DWord -Force
Set-ItemProperty -Path $rangeKey -Name 'https' -Value 1 -Type DWord -Force
Write-Host '  Local intranet range: 192.168.122.*'

# Internet zone (3): allow launching applications / unsafe files (1806=0 Enable)
$internetZone = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\3'
if (-not (Test-Path $internetZone)) { New-Item -Path $internetZone -Force | Out-Null }
Set-ItemProperty -Path $internetZone -Name '1806' -Value 0 -Type DWord -Force
Set-ItemProperty -Path $internetZone -Name '1803' -Value 0 -Type DWord -Force
Write-Host '  Internet zone: enabled file download + app launch (lab only)'

# Unblock Tier B scripts copied from Linux (Mark-of-the-Web)
$dirs = @(
    "$env:USERPROFILE\Desktop\SWG-Lab-TierB",
    'C:\ProgramData\AI-SWG\lab-qa\tier-b'
)
foreach ($dir in $dirs) {
    if (Test-Path $dir) {
        Get-ChildItem $dir -File | ForEach-Object { Unblock-File -LiteralPath $_.FullName -ErrorAction SilentlyContinue }
        Write-Host "  Unblocked files in $dir"
    }
}

# Refresh policy
try { gpupdate /force /target:user 2>&1 | Out-Null } catch { }

Write-Host ''
Write-Host 'PASS: browser security relaxed for lab. Try opening Edge:'
Write-Host '  Start-Process msedge.exe -ArgumentList "http://example.com/"'
Write-Host ''

$test = Read-Host 'Launch Edge to http://example.com/ now? [Y/n]'
if ($test -ne 'n' -and $test -ne 'N') {
    $edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
    if (-not (Test-Path $edge)) { $edge = Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe' }
    if (Test-Path $edge) {
        Start-Process -FilePath $edge -ArgumentList 'http://example.com/'
        Write-Host 'Edge launched.'
    } else {
        Write-Host 'WARN: msedge.exe not found — install Microsoft Edge or use curl for Tier B scripts.'
    }
}
