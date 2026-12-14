# Fix WINVM01 lab issues: S: share, Firefox offline install, stop console flash at logon.
$ErrorActionPreference = 'Continue'
$dir = 'C:\Program Files\AI-SWG'
$downloads = Join-Path $env:USERPROFILE 'Downloads'

Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SWG-Lab-Share' -ErrorAction SilentlyContinue

$mapScript = @'
$ErrorActionPreference = 'SilentlyContinue'
if (Test-Path 'S:\') { exit 0 }
$ready = $false
1..30 | ForEach-Object {
  if (Test-NetConnection 192.168.122.78 -Port 445 -WarningAction SilentlyContinue | Select-Object -ExpandProperty TcpTestSucceeded) { $ready = $true; break }
  Start-Sleep -Seconds 2
}
if (-not $ready) { exit 1 }
$sec = ConvertTo-SecureString 'swg' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential('WORKGROUP\swg', $sec)
New-PSDrive -Name S -PSProvider FileSystem -Root '\\192.168.122.78\swg-lab' -Credential $cred -Persist -Scope Global | Out-Null
'@
Set-Content -Path (Join-Path $dir 'map-lab-share-logon.ps1') -Value $mapScript -Encoding UTF8

Unregister-ScheduledTask -TaskName 'SWG Lab Share' -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dir\map-lab-share-logon.ps1`""
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -GroupId 'BUILTIN\Users' -RunLevel Limited
Register-ScheduledTask -TaskName 'SWG Lab Share' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$dir\map-lab-share-logon.ps1"

Write-Output "=== S: drive ==="
if (Test-Path 'S:\') { Get-ChildItem S:\ | Select-Object -ExpandProperty Name } else { Write-Output 'S: missing' }

$ca = Join-Path $dir 'ca.crt'
if (Test-Path $ca) { certutil -addstore Root $ca | Out-Null }

$curl = Join-Path $env:SystemRoot 'System32\curl.exe'
$fx = Join-Path $downloads 'Firefox Installer.exe'
& $curl -sS -L -o $fx -x http://192.168.122.79:80 --connect-timeout 30 --max-time 300 'https://download.mozilla.org/?product=firefox-latest&os=win64&lang=en-US'
$sz = if (Test-Path $fx) { (Get-Item $fx).Length } else { 0 }
Write-Output "Firefox download size=$sz path=$fx"
if ($sz -gt 1000000) {
  if (Test-Path 'S:\') { Copy-Item $fx 'S:\Firefox Installer.exe' -Force -ErrorAction SilentlyContinue }
  $p = Start-Process -FilePath $fx -ArgumentList '/S' -Wait -PassThru
  Write-Output "Firefox silent exit=$($p.ExitCode)"
  if (Test-Path 'C:\Program Files\Mozilla Firefox\firefox.exe') { Write-Output 'Firefox installed OK' }
}

$agent = Join-Path $dir 'SWG-Agent.exe'
if (Test-Path $agent) {
  Set-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SWG-Agent' -Value "`"$agent`"" -Type String -Force
  schtasks /Delete /TN 'SWG Agent' /F 2>$null | Out-Null
  schtasks /Create /TN 'SWG Agent' /TR "`"$agent`"" /SC ONLOGON /RL LIMITED /F 2>$null | Out-Null
}
Write-Output 'fix-winvm01-lab complete'
