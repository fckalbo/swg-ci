# Apply SWG lab proxy for the logged-on user (WinINET + WinHTTP).
# Writes 192.168.122.79:80 so Win11 Settings -> Proxy is not empty.
param(
    [string]$GatewayHost = $(if ($env:SWG_LAB_GATEWAY) { $env:SWG_LAB_GATEWAY } else { '192.168.122.79' }),
    [int]$GatewayPort = $(if ($env:SWG_LAB_GATEWAY_PORT) { [int]$env:SWG_LAB_GATEWAY_PORT } else { 80 })
)
$ErrorActionPreference = 'Stop'
$common = Join-Path $PSScriptRoot 'SWG-Agent-Common.ps1'
if (Test-Path $common) {
    . $common
    Set-SWGProxyForUserAndMachine -GatewayHost $GatewayHost -GatewayPort "$GatewayPort" | Out-Null
    Write-Output "OK: proxy=${GatewayHost}:${GatewayPort}"
    return
}

$proxy = "${GatewayHost}:${GatewayPort}"
$override = '<local>;localhost;127.*;192.168.122.*;*.corp.amastan.local'
$base = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$pol = 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
New-Item -Path $pol -Force | Out-Null
Set-ItemProperty -Path $base -Name ProxyEnable -Value 1 -Type DWord
Set-ItemProperty -Path $base -Name ProxyServer -Value $proxy -Type String
Set-ItemProperty -Path $base -Name ProxyOverride -Value $override -Type String
Set-ItemProperty -Path $pol -Name ProxyEnable -Value 1 -Type DWord
Set-ItemProperty -Path $pol -Name ProxyServer -Value $proxy -Type String
Set-ItemProperty -Path $pol -Name ProxyOverride -Value $override -Type String
Set-ItemProperty -Path $pol -Name AutoDetect -Value 0 -Type DWord
Remove-ItemProperty -Path $base -Name AutoConfigURL -ErrorAction SilentlyContinue
netsh winhttp set proxy "${GatewayHost}:${GatewayPort}" $override | Out-Null
Write-Output "OK: proxy=$proxy"
