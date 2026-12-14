$ErrorActionPreference = 'Continue'
function Line($k, $v) { Write-Output ("$k=" + $v) }

$Mgmt = '192.168.122.78'
$Bypass = "<local>;localhost;127.*;$Mgmt;*.corp.amastan.local"

function Set-Override([string]$root, [string]$tag) {
  $path = Join-Path $root 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
  if (-not (Test-Path "Registry::$path") -and -not (Test-Path $path)) {
    Line ($tag + '_INET') 'missing'
    return
  }
  $use = $(if (Test-Path $path) { $path } else { "Registry::$path" })
  try {
    Set-ItemProperty -Path $use -Name ProxyOverride -Value $Bypass -Type String -ErrorAction Stop
    $now = (Get-ItemProperty $use -Name ProxyOverride -ErrorAction SilentlyContinue).ProxyOverride
    Line ($tag + '_PROXY_OVERRIDE') $now
  } catch {
    Line ($tag + '_ERR') $_.Exception.Message
  }
}

Set-Override 'HKCU:' 'HKCU'
Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
  $own = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
  if (-not $own.User) { return }
  try {
    $sid = (New-Object System.Security.Principal.NTAccount($own.Domain, $own.User)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    Line 'CONSOLE_USER' ($own.Domain + '\' + $own.User)
    Set-Override ("Registry::HKEY_USERS\$sid") 'CONSOLE'
  } catch {
    Line 'CONSOLE_ERR' $_.Exception.Message
  }
}

try {
  netsh winhttp set proxy proxy-server="192.168.122.79:80" bypass-list="$Bypass" | Out-Null
  netsh winhttp show proxy | ForEach-Object { if ($_.Trim()) { Line 'WINHTTP' $_.Trim() } }
} catch {
  Line 'WINHTTP_ERR' $_.Exception.Message
}

Line 'BYPASS_SET' $Bypass
Write-Output 'WIN11_MGMT_BYPASS_DONE'
