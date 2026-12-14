# Run on Win01VM / Win02VM as Administrator before domain join.
# Fixes the common "DNS server not responding" error when ping to DC works.

Write-Host "=== Active adapters ===" -ForegroundColor Cyan
Get-NetAdapter | Where-Object Status -eq 'Up' | Format-Table Name, InterfaceDescription, MacAddress, LinkSpeed

Write-Host "=== Current DNS settings (IPv4) ===" -ForegroundColor Cyan
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | Format-Table InterfaceAlias, ServerAddresses

$dcIp = '192.168.122.10'
$domain = 'swg.local'

# Use the adapter that has a 192.168.122.x address
$labNic = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -like '192.168.122.*' -and $_.PrefixOrigin -ne 'WellKnown' } |
    Select-Object -First 1 -ExpandProperty InterfaceAlias

if (-not $labNic) {
    Write-Host "ERROR: No adapter with 192.168.122.x found. Set static IP first (.11 or .12)." -ForegroundColor Red
    exit 1
}

Write-Host "Using adapter: $labNic" -ForegroundColor Green

# Single DNS server on the lab adapter only
Set-DnsClientServerAddress -InterfaceAlias $labNic -ServerAddresses $dcIp
Set-DnsClientServerAddress -InterfaceAlias $labNic -ServerAddresses @() -AddressFamily IPv6 -ErrorAction SilentlyContinue

# Remove DNS from other adapters (WSL, Hyper-V, etc.)
Get-NetAdapter | Where-Object { $_.Name -ne $labNic -and $_.Status -eq 'Up' } | ForEach-Object {
    Set-DnsClientServerAddress -InterfaceAlias $_.Name -ResetServerAddresses -ErrorAction SilentlyContinue
}

Set-DnsClientGlobalSetting -SuffixSearchList @($domain) -ErrorAction SilentlyContinue
Clear-DnsClientCache

Write-Host "`n=== Tests (must succeed before domain join) ===" -ForegroundColor Cyan
ping -n 2 $dcIp
Write-Host "`n--- nslookup swg.local ---"
nslookup $domain $dcIp
Write-Host "`n--- nslookup SRV (domain join needs this) ---"
nslookup -type=srv _ldap._tcp.dc._msdcs.$domain $dcIp

Write-Host "`nIf SRV lookup shows DC01.swg.local, join domain swg.local with SWG\Administrateur" -ForegroundColor Green
