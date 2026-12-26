# Day-1 Windows agent DLP smoke (run on Windows VM after building dist/*.exe).
# Usage:
#   $env:SWG_ENROLL_CODE = '<enroll-code>'; .\smoke-dlp-day1.ps1 -Server http://192.168.122.244:8000
# P3 ENROL-CODE-PS-EVENTLOG: the code comes in SWG_ENROLL_CODE, never as -Code or --code.
param(
  [Parameter(Mandatory = $true)][string]$Server,
  [string]$Code,
  [string]$Dist = ".\dist"
)

$ErrorActionPreference = "Stop"
if ($PSBoundParameters.ContainsKey('Code')) {
  throw '-Code is refused and nothing was sent: a code on the PowerShell command line is written to the Windows PowerShell event log, which every user of this PC can read. Revoke that code in the Admin UI, then enrol with a new one passed in SWG_ENROLL_CODE.'
}
$enrolCode = $env:SWG_ENROLL_CODE
Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue
if (-not $enrolCode) {
  throw 'No enrolment code: set SWG_ENROLL_CODE for this run.'
}
$cli = Join-Path $Dist "swg-agent-cli.exe"
$svc = Join-Path $Dist "SWG-Agent-Service.exe"
$tray = Join-Path $Dist "SWG-Agent.exe"

foreach ($b in @($cli, $svc, $tray)) {
  if (-not (Test-Path $b)) { throw "Missing $b — build Windows binaries first" }
}

Write-Host "==> Enroll"
$env:SWG_ENROLL_CODE = $enrolCode
try {
  & $cli enroll --server $Server
} finally {
  Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue
  $enrolCode = $null
}

Write-Host "==> Start service (foreground for lab)"
$svcProc = Start-Process -FilePath $svc -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3

Write-Host "==> Start tray (clipboard/print bridges)"
$trayProc = Start-Process -FilePath $tray -PassThru
Start-Sleep -Seconds 2

Write-Host "==> Status / reconcile"
& $cli status
& $cli reconcile-once

Write-Host @"

Manual checks:
  1) Copy a USB file → expect spool flush / dlp_events channel=endpoint dest_class=usb
  2) Copy text with a test PAN (4111...) → expect a dest_class=clipboard event (flag only: the clipboard is never cleared; needs the DLP clipboard channel on)
  3) Print to Microsoft Print to PDF → dest_class=print event
  4) Disconnect network, copy again, reconnect → dlp-flush clears spool (batches <=100)

Press Enter to stop service/tray…
"@
[void][System.Console]::ReadLine()

Stop-Process -Id $svcProc.Id -Force -ErrorAction SilentlyContinue
Stop-Process -Id $trayProc.Id -Force -ErrorAction SilentlyContinue
Write-Host "Done."
