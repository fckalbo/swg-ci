# SWG Lab AD Seed Script — run on DC01 as Domain Admin.
# See docsV2/LAB_AD_INVENTORY.md for users, groups, passwords.
$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory
Import-Module GroupPolicy

$Domain = Get-ADDomain
$DomainDN = $Domain.DistinguishedName
$DnsRoot = $Domain.DNSRoot
$labOuName = if ($env:LAB_OU) { $env:LAB_OU } else { "Amastan-Lab" }
$labPath = "OU=$labOuName,$DomainDN"
$usersPath = "OU=Users,$labPath"
$groupsPath = "OU=Groups,$labPath"
$ProxyOverride = "<local>;localhost;127.*;192.168.122.*;*.$DnsRoot"
$DefaultPassword = ConvertTo-SecureString "Lab!Pass2026#Xk9" -AsPlainText -Force

Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DNSRoot `
  -MinPasswordLength 8 -ComplexityEnabled $true -LockoutThreshold 5 `
  -ReversibleEncryptionEnabled $false -PasswordHistoryCount 0

function Ensure-OU($name, $path) {
  if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$name'" -SearchBase $path -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name $name -Path $path -ProtectedFromAccidentalDeletion $true
  }
}

Ensure-OU $labOuName $DomainDN
Ensure-OU "Users" $labPath
Ensure-OU "Groups" $labPath
Ensure-OU "Computers" $labPath
Ensure-OU "ServiceAccounts" $labPath

$groupDefs = @(
  "SWG-Domain-Admins", "SWG-Operators", "SWG-Developers", "SWG-Analysts",
  "SWG-Standard-Users", "SWG-Pilot-Users", "SWG-Proxy-Clients", "SWG-Appeals-Testers"
)
foreach ($g in $groupDefs) {
  if (-not (Get-ADGroup -Filter "Name -eq '$g'" -SearchBase $groupsPath -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
    New-ADGroup -Name $g -GroupScope Global -GroupCategory Security -Path $groupsPath
  }
}

function Ensure-User($sam, $display, $groups) {
  if (-not (Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue)) {
    $parts = $display -split ' ', 2
    New-ADUser -SamAccountName $sam -UserPrincipalName "$sam@$DnsRoot" `
      -Name $display -DisplayName $display -GivenName $parts[0] -Surname $parts[1] `
      -Path $usersPath -AccountPassword $DefaultPassword `
      -Enabled $true -PasswordNeverExpires $true -ChangePasswordAtLogon $false
  } else {
    Set-ADAccountPassword -Identity $sam -NewPassword $DefaultPassword -Reset
    Enable-ADAccount -Identity $sam
  }
  foreach ($grp in $groups) { Add-ADGroupMember -Identity $grp -Members $sam -ErrorAction SilentlyContinue }
}

Ensure-User "swg.admin" "SWG Admin" @("SWG-Domain-Admins", "SWG-Operators")
Ensure-User "swg.operator" "SWG Operator" @("SWG-Operators")
Ensure-User "dev.alice" "Alice Developer" @("SWG-Developers", "SWG-Proxy-Clients")
Ensure-User "dev.bob" "Bob Developer" @("SWG-Developers", "SWG-Proxy-Clients")
Ensure-User "analyst.carol" "Carol Analyst" @("SWG-Analysts", "SWG-Proxy-Clients")
Ensure-User "user.dave" "Dave User" @("SWG-Standard-Users", "SWG-Proxy-Clients")
Ensure-User "user.eve" "Eve User" @("SWG-Standard-Users", "SWG-Proxy-Clients")
Ensure-User "pilot.frank" "Frank Pilot" @("SWG-Pilot-Users", "SWG-Proxy-Clients")
Ensure-User "appeal.grace" "Grace Appeal" @("SWG-Appeals-Testers", "SWG-Standard-Users")

$domainAdmins = Get-ADGroup -Filter "SID -eq '$((Get-ADDomain).DomainSID)-512'"
Add-ADGroupMember -Identity $domainAdmins -Members "swg.admin" -ErrorAction SilentlyContinue

function Ensure-GPO($name) {
  if (-not (Get-GPO -Name $name -ErrorAction SilentlyContinue)) { New-GPO -Name $name | Out-Null }
}

Ensure-GPO "SWG-Lab-Baseline"
Set-GPRegistryValue -Name "SWG-Lab-Baseline" -Key "HKLM\Software\Policies\Microsoft\Windows\System" -ValueName "EnableSmartScreen" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Lab-Baseline" -Key "HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop" -ValueName "ScreenSaveTimeOut" -Type String -Value "600"
New-GPLink -Name "SWG-Lab-Baseline" -Target $labPath -LinkEnabled Yes -ErrorAction SilentlyContinue

Ensure-GPO "SWG-Pilot-Strict"
Set-GPRegistryValue -Name "SWG-Pilot-Strict" -Key "HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop" -ValueName "ScreenSaveTimeOut" -Type String -Value "300"
Set-GPRegistryValue -Name "SWG-Pilot-Strict" -Key "HKLM\Software\Policies\Microsoft\Windows\Explorer" -ValueName "NoAutoplayfornonVolume" -Type DWord -Value 1
New-GPLink -Name "SWG-Pilot-Strict" -Target $usersPath -LinkEnabled Yes -ErrorAction SilentlyContinue

Ensure-GPO "SWG-Proxy-Clients"
Set-GPRegistryValue -Name "SWG-Proxy-Clients" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Proxy-Clients" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value "192.168.122.79:80"
Set-GPRegistryValue -Name "SWG-Proxy-Clients" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
New-GPLink -Name "SWG-Proxy-Clients" -Target $usersPath -LinkEnabled Yes -ErrorAction SilentlyContinue
Set-GPPermissions -Name "SWG-Proxy-Clients" -TargetName "Authenticated Users" -TargetType Group -PermissionLevel GpoRead -Replace
Set-GPPermissions -Name "SWG-Proxy-Clients" -TargetName "SWG-Proxy-Clients" -TargetType Group -PermissionLevel GpoApply

$computersPath = "OU=Computers,$labPath"
Ensure-GPO "SWG-Lab-Client-Proxy"
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value "192.168.122.79:80"
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\System\GroupPolicy" -ValueName "UserPolicyMode" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value "192.168.122.79:80"
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "AutoDetect" -Type DWord -Value 0
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value "192.168.122.79:80"
Set-GPRegistryValue -Name "SWG-Lab-Client-Proxy" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
New-GPLink -Name "SWG-Lab-Client-Proxy" -Target $computersPath -LinkEnabled Yes -ErrorAction SilentlyContinue

Ensure-GPO "SWG-Developers-Note"

Write-Output "SWG AD seed complete."
