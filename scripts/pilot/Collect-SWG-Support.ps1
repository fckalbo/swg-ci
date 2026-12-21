# Collect an Amastan agent support bundle (run as Administrator). P7.
# Writes a .zip on the Desktop: service + tray status, proxy settings, CA trust, agent logs,
# state.json WITHOUT the device token. Nothing is sent anywhere; the user decides who gets it.
param(
  [string]$OutDir = [Environment]::GetFolderPath('Desktop')
)

$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$work = Join-Path $env:TEMP "swg-support-$stamp"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$installDir = 'C:\Program Files\AI-SWG'
$stateDir = 'C:\ProgramData\AI-SWG\pilot'

function Save([string]$name, [scriptblock]$block) {
  try { & $block 2>&1 | Out-File -FilePath (Join-Path $work $name) -Encoding utf8 -Width 300 }
  catch { "ERROR: $_" | Out-File -FilePath (Join-Path $work $name) -Encoding utf8 }
}

Save 'system.txt' { Get-ComputerInfo -Property CsName, OsName, OsVersion, OsBuildNumber, CsDomain, TimeZone }
Save 'service.txt' { Get-Service SWGAgent | Format-List *; sc.exe qc SWGAgent }
Save 'processes.txt' { Get-Process SWG-Agent* -ErrorAction SilentlyContinue | Format-Table Id, ProcessName, StartTime, Path -AutoSize }
Save 'agent-status.txt' { & (Join-Path $installDir 'SWG-Agent-CLI.exe') status }
Save 'agent-version.txt' { Get-Item (Join-Path $installDir 'SWG-Agent*.exe') | Select-Object Name, Length, LastWriteTime, @{n='Version';e={$_.VersionInfo.FileVersion}} }
Save 'signature.txt' { Get-AuthenticodeSignature (Join-Path $installDir 'SWG-Agent*.exe') | Format-List Path, Status, StatusMessage, SignerCertificate }
Save 'proxy-wininet.txt' { Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable, ProxyServer, ProxyOverride, AutoConfigURL }
Save 'proxy-machine.txt' { Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue; netsh winhttp show proxy }
Save 'ca-trust.txt' { Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -match 'AI-SWG|Amastan' } | Format-List Subject, Thumbprint, NotAfter }
Save 'network.txt' { ipconfig /all; Get-DnsClientServerAddress -AddressFamily IPv4 }
Save 'events.txt' { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddDays(-2) } -MaxEvents 300 -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match 'SWG|AI-SWG' -or $_.Message -match 'SWG' } | Format-List TimeCreated, Id, LevelDisplayName, Message }

# Logs: last 2000 lines of every *.log in the state folder.
Get-ChildItem -Path $stateDir -Filter *.log -ErrorAction SilentlyContinue | ForEach-Object {
  Get-Content -Path $_.FullName -Tail 2000 | Out-File -FilePath (Join-Path $work "log-$($_.Name)") -Encoding utf8
}
# W6F-INSTALL-R5: the tray writes tray.log in the state folder's user subfolder.
Get-ChildItem -Path (Join-Path $stateDir 'user') -Filter *.log -ErrorAction SilentlyContinue | ForEach-Object {
  Get-Content -Path $_.FullName -Tail 2000 | Out-File -FilePath (Join-Path $work "log-user-$($_.Name)") -Encoding utf8
}

# State without secrets: after F-208 enrolment writes only device_token_enc (DPAPI).
# Redact both forms so older state.json files are safe too. The token never leaves the PC.
$statePath = Join-Path $stateDir 'state.json'
if (Test-Path $statePath) {
  try {
    $st = Get-Content -Raw -Path $statePath | ConvertFrom-Json
    foreach ($k in 'device_token', 'device_token_enc', 'desired_state_json', 'signed_counters') {
      if ($st.PSObject.Properties.Name -contains $k) { $st.$k = '<redacted>' }
    }
    $st | ConvertTo-Json -Depth 6 | Out-File -FilePath (Join-Path $work 'state-redacted.json') -Encoding utf8
  } catch { "state.json could not be parsed: $_" | Out-File (Join-Path $work 'state-redacted.json') }
}

$zip = Join-Path $OutDir "Amastan-Agent-Support-$env:COMPUTERNAME-$stamp.zip"
Compress-Archive -Path (Join-Path $work '*') -DestinationPath $zip -Force
Remove-Item -Recurse -Force $work
Write-Host "Support bundle: $zip"
