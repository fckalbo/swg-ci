# First boot on amastan-win11-01: static IP, DNS=DC, WinRM, join corp.amastan.local.
$ErrorActionPreference = "Stop"
$Log = "C:\Lab\firstboot.log"
New-Item -ItemType Directory -Force -Path C:\Lab | Out-Null
function Log($m) { $line = "$(Get-Date -Format o) $m"; Add-Content -Path $Log -Value $line; Write-Output $line }

$Ip = "192.168.122.21"
$Prefix = 24
$Gw = "192.168.122.1"
$DcIp = "192.168.122.20"
$Domain = "corp.amastan.local"
$AdminPass = "CHANGE_ME_LAB_PASSWORD"
$MarkerJoin = "C:\Lab\joined.flag"
$ShareHost = "192.168.122.78"

function Set-LabIp {
  $if = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
  if (-not $if) { throw "No up NIC" }
  Get-NetIPAddress -InterfaceIndex $if.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.PrefixOrigin -ne "WellKnown" } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetRoute -InterfaceIndex $if.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
  New-NetIPAddress -InterfaceIndex $if.ifIndex -IPAddress $Ip -PrefixLength $Prefix -DefaultGateway $Gw | Out-Null
  Set-DnsClientServerAddress -InterfaceIndex $if.ifIndex -ServerAddresses $DcIp
}

function Enable-LabWinRM {
  Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue
  Enable-PSRemoting -Force -SkipNetworkProfileCheck
  winrm quickconfig -q
  winrm set winrm/config/service '@{AllowUnencrypted="true"}'
  winrm set winrm/config/service/auth '@{Basic="true"}'
  netsh advfirewall firewall add rule name="ICMP-Echo" dir=in action=allow protocol=icmpv4:8,any | Out-Null
  netsh advfirewall firewall add rule name="WinRM-HTTP" dir=in action=allow protocol=TCP localport=5985 | Out-Null
}

Log "FirstBoot-WIN11 start"
Rename-Computer -NewName "WIN11-01" -Force -ErrorAction SilentlyContinue
Set-LabIp
Enable-LabWinRM

if (Test-Path $MarkerJoin) {
  Log "Already domain-joined"
  try {
    net use S: "\\${ShareHost}\swg-lab" /user:WORKGROUP\swg swg /persistent:yes
    Log "Mapped S: to \\${ShareHost}\swg-lab"
  } catch { Log "share map: $_" }
  exit 0
}

Log "Waiting for DC LDAP $DcIp:389"
$ready = $false
for ($i = 0; $i -lt 90; $i++) {
  $t = Test-NetConnection -ComputerName $DcIp -Port 389 -WarningAction SilentlyContinue
  if ($t.TcpTestSucceeded) { $ready = $true; break }
  Start-Sleep -Seconds 10
}
if (-not $ready) {
  Log "DC not ready yet; will retry on next boot"
  exit 0
}

$sec = ConvertTo-SecureString $AdminPass -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential ("$Domain\Administrator", $sec)
Log "Joining $Domain"
Add-Computer -DomainName $Domain -Credential $cred -Force
Set-Content -Path $MarkerJoin -Value (Get-Date -Format o)
Log "Join requested; rebooting"
Restart-Computer -Force
