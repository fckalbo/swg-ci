$ErrorActionPreference = 'Continue'
$pass = ConvertTo-SecureString 'CHANGE_ME_LAB_PASSWORD' -AsPlainText -Force

foreach ($name in @('Administrateur', 'Administrator')) {
  try {
    Set-LocalUser -Name $name -Password $pass -ErrorAction Stop
    Enable-LocalUser -Name $name -ErrorAction SilentlyContinue
  } catch {}
}

Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Item WSMan:\localhost\Service\AllowUnencryptedAccess $true -Force
Set-Item WSMan:\localhost\Client\TrustedHosts -Value '*' -Force
Set-Service WinRM -StartupType Automatic
Start-Service WinRM
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False

$labNic = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.IPAddress -like '192.168.122.*' -and $_.PrefixOrigin -ne 'WellKnown' } |
  Select-Object -First 1 -ExpandProperty InterfaceAlias

if (-not $labNic) {
  $labNic = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
}
if ($labNic) {
  Set-DnsClientServerAddress -InterfaceAlias $labNic -ServerAddresses @('192.168.122.10')
  Get-NetAdapter | Where-Object { $_.Name -ne $labNic -and $_.Status -eq 'Up' } | ForEach-Object {
    Set-DnsClientServerAddress -InterfaceAlias $_.Name -ResetServerAddresses -ErrorAction SilentlyContinue
  }
}

Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name EnableMulticast -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name EnableMulticast -Value 0 -Type DWord
Get-DnsClientNrptRule | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue
Add-DnsClientNrptRule -Namespace '.swg.local' -NameServers '192.168.122.10' -DisplayName 'SWG-Lab-DNS' -ErrorAction SilentlyContinue
Add-DnsClientNrptRule -Namespace 'swg.local' -NameServers '192.168.122.10' -DisplayName 'SWG-Lab-DNS-root' -ErrorAction SilentlyContinue
Clear-DnsClientCache
Restart-Service Dnscache -Force -ErrorAction SilentlyContinue

$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
if (-not (Select-String -Path $hostsPath -Pattern 'DC01.swg.local' -Quiet)) {
  Add-Content -Path $hostsPath -Value "`n192.168.122.10`tDC01.swg.local`tDC01`tswg.local"
}

$cs = Get-CimInstance Win32_ComputerSystem
if (-not $cs.PartOfDomain) {
  cmd /c "netdom join %COMPUTERNAME% /domain:swg.local /dcname:DC01 /userd:SWG\Administrateur /passwordd:CHANGE_ME_LAB_PASSWORD /reboot:0"
  if ($LASTEXITCODE -eq 0) {
    Restart-Computer -Force
  }
}
