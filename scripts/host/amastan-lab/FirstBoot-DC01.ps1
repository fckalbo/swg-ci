# First boot on amastan-dc01: static IP, WinRM, promote corp.amastan.local, seed OU/GPO.
$ErrorActionPreference = "Stop"
$Log = "C:\Lab\firstboot.log"
New-Item -ItemType Directory -Force -Path C:\Lab | Out-Null
function Log($m) { $line = "$(Get-Date -Format o) $m"; Add-Content -Path $Log -Value $line; Write-Output $line }

$Ip = "192.168.122.20"
$Prefix = 24
$Gw = "192.168.122.1"
$Domain = "corp.amastan.local"
$Netbios = "CORP"
$AdminPass = "CHANGE_ME_LAB_PASSWORD"
$MarkerPromote = "C:\Lab\promoted.flag"
$MarkerSeed = "C:\Lab\seeded.flag"

function Set-LabIp($address, $dns) {
  $if = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
  if (-not $if) { throw "No up NIC" }
  Get-NetIPAddress -InterfaceIndex $if.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.PrefixOrigin -ne "WellKnown" } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetRoute -InterfaceIndex $if.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
  New-NetIPAddress -InterfaceIndex $if.ifIndex -IPAddress $address -PrefixLength $Prefix -DefaultGateway $Gw | Out-Null
  Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses $dns
}

function Enable-LabWinRM {
  Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue
  Enable-PSRemoting -Force -SkipNetworkProfileCheck
  winrm quickconfig -q
  winrm set winrm/config/service '@{AllowUnencrypted="true"}'
  winrm set winrm/config/service/auth '@{Basic="true"}'
  netsh advfirewall firewall add rule name="ICMP-Echo" dir=in action=allow protocol=icmpv4:8,any | Out-Null
  netsh advfirewall firewall add rule name="WinRM-HTTP" dir=in action=allow protocol=TCP localport=5985 | Out-Null
  netsh advfirewall firewall add rule name="LDAP" dir=in action=allow protocol=TCP localport=389 | Out-Null
  netsh advfirewall firewall add rule name="LDAPS" dir=in action=allow protocol=TCP localport=636 | Out-Null
  netsh advfirewall firewall add rule name="DNS-UDP" dir=in action=allow protocol=UDP localport=53 | Out-Null
  netsh advfirewall firewall add rule name="DNS-TCP" dir=in action=allow protocol=TCP localport=53 | Out-Null
  netsh advfirewall firewall add rule name="Kerberos" dir=in action=allow protocol=TCP localport=88 | Out-Null
}

Log "FirstBoot-DC01 start"
Enable-LabWinRM

if (-not (Test-Path $MarkerPromote)) {
  Log "Setting static IP $Ip"
  Set-LabIp $Ip @("192.168.122.1")
  Rename-Computer -NewName "DC01" -Force -ErrorAction SilentlyContinue
  Log "Installing AD DS + DNS"
  Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
  $safe = ConvertTo-SecureString $AdminPass -AsPlainText -Force
  Log "Promoting forest $Domain"
  Install-ADDSForest `
    -DomainName $Domain `
    -DomainNetbiosName $Netbios `
    -SafeModeAdministratorPassword $safe `
    -InstallDns `
    -CreateDnsDelegation:$false `
    -DatabasePath "C:\Windows\NTDS" `
    -LogPath "C:\Windows\NTDS" `
    -SysvolPath "C:\Windows\SYSVOL" `
    -Force `
    -NoRebootOnCompletion:$false
  Set-Content -Path $MarkerPromote -Value (Get-Date -Format o)
  Log "Promote requested; reboot expected"
  exit 0
}

Log "Already promoted; seed AD"
Set-LabIp $Ip @("127.0.0.1", "192.168.122.1")
try {
  Set-DnsServerForwarder -IPAddress "192.168.122.1" -PassThru | Out-Null
} catch { Log "forwarder: $_" }

if (-not (Test-Path $MarkerSeed)) {
  $seed = "C:\Lab\seed-ad-lab.ps1"
  if (Test-Path $seed) {
    Log "Running seed-ad-lab.ps1"
    & $seed
    Set-Content -Path $MarkerSeed -Value (Get-Date -Format o)
    Log "Seed complete"
  } else {
    Log "WARN: seed-ad-lab.ps1 missing"
  }
}

Enable-LabWinRM
Log "FirstBoot-DC01 done"
