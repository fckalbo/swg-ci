# Apply / refresh SWG proxy GPOs on DC01 and lab clients. Run on DC as Domain Admin.
$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory
Import-Module GroupPolicy

$ProxyServer = "192.168.122.79:80"
$Domain = Get-ADDomain
$DomainDN = $Domain.DistinguishedName
$labOuName = if ($env:LAB_OU) { $env:LAB_OU } else { "Amastan-Lab" }
$ProxyOverride = "<local>;localhost;127.*;192.168.122.*;*.$($Domain.DNSRoot)"
$labPath = "OU=$labOuName,$DomainDN"
$usersPath = "OU=Users,$labPath"
$computersPath = "OU=Computers,$labPath"

function Ensure-GPO($name) {
  if (-not (Get-GPO -Name $name -ErrorAction SilentlyContinue)) { New-GPO -Name $name | Out-Null }
}

Ensure-GPO "SWG-Proxy-Clients"
Set-GPRegistryValue -Name "SWG-Proxy-Clients" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Proxy-Clients" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value $ProxyServer
Set-GPRegistryValue -Name "SWG-Proxy-Clients" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
New-GPLink -Name "SWG-Proxy-Clients" -Target $usersPath -LinkEnabled Yes -ErrorAction SilentlyContinue
Set-GPPermissions -Name "SWG-Proxy-Clients" -TargetName "Authenticated Users" -TargetType Group -PermissionLevel GpoRead -Replace
Set-GPPermissions -Name "SWG-Proxy-Clients" -TargetName "SWG-Proxy-Clients" -TargetType Group -PermissionLevel GpoApply

Ensure-GPO "SWG-Lab-Client-Proxy"
# Machine WinINET proxy (legacy apps / system)
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value $ProxyServer
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
# Loopback merge: apply User config below to every user on lab PCs (shows in Settings UI)
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\System\GroupPolicy" -ValueName "UserPolicyMode" -Type DWord -Value 1
# User WinINET proxy (Edge/Settings read HKCU after loopback)
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value $ProxyServer
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "AutoDetect" -Type DWord -Value 0
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value $ProxyServer
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
New-GPLink -Name "SWG-Lab-Client-Proxy" -Target $computersPath -LinkEnabled Yes -ErrorAction SilentlyContinue

foreach ($n in @("WINVM01", "WINVM02")) {
  $c = Get-ADComputer $n -ErrorAction SilentlyContinue
  if ($c -and $c.DistinguishedName -notlike "*OU=Computers,OU=SWG-Lab*") {
    Move-ADObject -Identity $c.DistinguishedName -TargetPath $computersPath
    Write-Output "Moved $n -> $computersPath"
  }
}

Write-Output "Proxy GPOs applied. On clients run: gpupdate /force"
