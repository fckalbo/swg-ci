# Windows lab smoke: direct proxy (.79:80), undo, reconcile, verify PAC stays empty.
$ErrorActionPreference = "Stop"
$cli = $env:SWG_AGENT_CLI
if (-not $cli) { $cli = ".\bin\SWG-Agent-CLI.exe" }
if (-not (Test-Path $cli)) { throw "CLI not found: $cli" }

Write-Host "== reconcile-once (apply desired direct proxy) =="
& $cli reconcile-once

$keyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
$beforePac = (Get-ItemProperty -Path $keyPath -Name AutoConfigURL -ErrorAction SilentlyContinue).AutoConfigURL
Write-Host "AutoConfigURL before undo: $beforePac"

Write-Host "== simulate user undo =="
Remove-ItemProperty -Path $keyPath -Name AutoConfigURL -ErrorAction SilentlyContinue
Set-ItemProperty -Path $keyPath -Name ProxyEnable -Value 0

Write-Host "== reconcile-once (repair) =="
& $cli reconcile-once

$afterPac = (Get-ItemProperty -Path $keyPath -Name AutoConfigURL -ErrorAction SilentlyContinue).AutoConfigURL
$en = (Get-ItemProperty -Path $keyPath -Name ProxyEnable).ProxyEnable
$server = (Get-ItemProperty -Path $keyPath -Name ProxyServer).ProxyServer
Write-Host "AutoConfigURL after repair: $afterPac"
Write-Host "ProxyEnable=$en ProxyServer=$server"
if ($afterPac) {
  throw "FAIL: PAC came back (direct mode must keep AutoConfigURL empty)"
}
if ($en -ne 1 -or $server -notmatch '192.168.122.79:80') {
  throw "FAIL: direct proxy not repaired"
}
Write-Host "PASS: direct proxy repaired; PAC empty"
