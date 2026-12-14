# Seed corp.amastan.local using -Server localhost (ADWS locator can lag after promote).
$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory
Import-Module GroupPolicy

$if = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
if ($if) {
  Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses @("127.0.0.1", "192.168.122.1")
}
ipconfig /flushdns | Out-Null

$Domain = Get-ADDomain -Server localhost
$DomainDN = $Domain.DistinguishedName
$DnsRoot = $Domain.DNSRoot
$labOuName = "Amastan-Lab"
$labPath = "OU=$labOuName,$DomainDN"
$usersPath = "OU=Users,$labPath"
$groupsPath = "OU=Groups,$labPath"
$computersPath = "OU=Computers,$labPath"
$ProxyOverride = "<local>;localhost;127.*;192.168.122.*;*.$DnsRoot"
$DefaultPassword = ConvertTo-SecureString "Lab!Pass2026#Xk9" -AsPlainText -Force
$S = "localhost"

function Ensure-OU($name, $path) {
  if (-not (Get-ADOrganizationalUnit -Server $S -Filter "Name -eq '$name'" -SearchBase $path -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Server $S -Name $name -Path $path -ProtectedFromAccidentalDeletion $true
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
  if (-not (Get-ADGroup -Server $S -Filter "Name -eq '$g'" -SearchBase $groupsPath -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
    New-ADGroup -Server $S -Name $g -GroupScope Global -GroupCategory Security -Path $groupsPath
  }
}

function Ensure-User($sam, $display, $groups) {
  if (-not (Get-ADUser -Server $S -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue)) {
    $parts = $display -split " ", 2
    New-ADUser -Server $S -SamAccountName $sam -UserPrincipalName "$sam@$DnsRoot" `
      -Name $display -DisplayName $display -GivenName $parts[0] -Surname $parts[1] `
      -Path $usersPath -AccountPassword $DefaultPassword `
      -Enabled $true -PasswordNeverExpires $true -ChangePasswordAtLogon $false
  } else {
    Set-ADAccountPassword -Server $S -Identity $sam -NewPassword $DefaultPassword -Reset
    Enable-ADAccount -Server $S -Identity $sam
  }
  foreach ($grp in $groups) { Add-ADGroupMember -Server $S -Identity $grp -Members $sam -ErrorAction SilentlyContinue }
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

$domainAdmins = Get-ADGroup -Server $S -Filter "SID -eq '$((Get-ADDomain -Server $S).DomainSID)-512'"
Add-ADGroupMember -Server $S -Identity $domainAdmins -Members "swg.admin" -ErrorAction SilentlyContinue

function Ensure-GPO($name) {
  if (-not (Get-GPO -Server $S -Name $name -ErrorAction SilentlyContinue)) { New-GPO -Server $S -Name $name | Out-Null }
}

Ensure-GPO "SWG-Lab-Baseline"
Set-GPRegistryValue -Server $S -Name "SWG-Lab-Baseline" -Key "HKLM\Software\Policies\Microsoft\Windows\System" -ValueName "EnableSmartScreen" -Type DWord -Value 1
New-GPLink -Server $S -Name "SWG-Lab-Baseline" -Target $labPath -LinkEnabled Yes -ErrorAction SilentlyContinue

Ensure-GPO "SWG-Proxy-Clients"
Set-GPRegistryValue -Server $S -Name "SWG-Proxy-Clients" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Server $S -Name "SWG-Proxy-Clients" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value "192.168.122.79:80"
Set-GPRegistryValue -Server $S -Name "SWG-Proxy-Clients" -Key "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
New-GPLink -Server $S -Name "SWG-Proxy-Clients" -Target $usersPath -LinkEnabled Yes -ErrorAction SilentlyContinue

Ensure-GPO "SWG-Lab-Client-Proxy"
Set-GPRegistryValue -Server $S -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyEnable" -Type DWord -Value 1
Set-GPRegistryValue -Server $S -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyServer" -Type String -Value "192.168.122.79:80"
Set-GPRegistryValue -Server $S -Name "SWG-Lab-Client-Proxy" -Key "HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -ValueName "ProxyOverride" -Type String -Value $ProxyOverride
New-GPLink -Server $S -Name "SWG-Lab-Client-Proxy" -Target $computersPath -LinkEnabled Yes -ErrorAction SilentlyContinue

Write-Output "SEED_OK domain=$DnsRoot"
Get-ADUser -Server $S -Filter * -SearchBase $usersPath | Select-Object -ExpandProperty SamAccountName
