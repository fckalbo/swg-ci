$ErrorActionPreference = 'Continue'
function Line($k, $v) { Write-Output ("$k=" + $v) }

$cs = Get-CimInstance Win32_ComputerSystem
Line 'HOSTNAME' $cs.Name
Line 'LOGGED_ON' $(if ($cs.UserName) { $cs.UserName } else { 'none' })
Line 'WINRM_USER' ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)
Line 'UTC_NOW' ([DateTime]::UtcNow.ToString('o'))

Line 'PILOT_STATE_DIR_PROCESS' $(if ($env:PILOT_STATE_DIR) { $env:PILOT_STATE_DIR } else { '<unset>' })
Line 'PILOT_STATE_DIR_MACHINE' ([Environment]::GetEnvironmentVariable('PILOT_STATE_DIR', 'Machine'))
Line 'PILOT_STATE_DIR_USER' ([Environment]::GetEnvironmentVariable('PILOT_STATE_DIR', 'User'))

$prog = 'C:\ProgramData\AI-SWG\pilot'
$homeState = Join-Path $env:USERPROFILE '.config\ai-swg-pilot'
Line 'PROGRAMDATA_DIR' $prog
Line 'USER_HOME_DIR' $homeState

function Dump-StateFile([string]$path, [string]$tag) {
  if (-not (Test-Path $path)) { Line ($tag + '_EXISTS') 'no'; return }
  Line ($tag + '_EXISTS') 'yes'
  Line ($tag + '_BYTES') (Get-Item $path).Length
  try {
    $j = Get-Content $path -Raw | ConvertFrom-Json
    Line ($tag + '_DEVICE_ID') $(if ($j.device_id) { $j.device_id } else { 'empty' })
    Line ($tag + '_SERVER') $(if ($j.server) { $j.server } else { 'empty' })
    Line ($tag + '_HAS_PLAIN_TOKEN') $(if ($j.device_token) { 'yes' } else { 'no' })
    Line ($tag + '_HAS_ENC_TOKEN') $(if ($j.device_token_enc) { 'yes' } else { 'no' })
    Line ($tag + '_LAST_HB') $(if ($j.last_heartbeat) { $j.last_heartbeat } else { 'empty' })
    Line ($tag + '_CA_PATH') $(if ($j.ca_cert_path) { $j.ca_cert_path } else { 'empty' })
  } catch { Line ($tag + '_PARSE') $_.Exception.Message }
}

Dump-StateFile (Join-Path $prog 'state.json') 'PD_STATE'
Dump-StateFile (Join-Path $homeState 'state.json') 'HOME_STATE'
$rt = Join-Path $prog 'runtime-status.json'
if (Test-Path $rt) {
  Line 'PD_RUNTIME' ((Get-Content $rt -Raw) -replace '\s+', ' ')
} else { Line 'PD_RUNTIME' 'missing' }

$svc = Get-Service SWGAgent -ErrorAction SilentlyContinue
Line 'SERVICE' $(if ($svc) { $svc.Status.ToString() } else { 'missing' })
$cli = 'C:\Program Files\AI-SWG\SWG-Agent-CLI.exe'
Line 'CLI' $(if (Test-Path $cli) { $cli } else { 'missing' })
if (Test-Path $cli) {
  $env:PILOT_STATE_DIR = $prog
  try {
    $st = & $cli status 2>&1 | Out-String
    Line 'CLI_STATUS' (($st -replace '\s+', ' ').Substring(0, [Math]::Min(400, ($st -replace '\s+', ' ').Length)))
  } catch { Line 'CLI_STATUS_ERR' $_.Exception.Message }
}

# HKCU of WinRM vs console Administrateur
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
Line 'HKCU_PROXY_ENABLE' $inet.ProxyEnable
Line 'HKCU_PROXY_SERVER' $inet.ProxyServer
Line 'HKCU_PAC' $inet.AutoConfigURL
Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
  $own = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
  if (-not $own.User) { return }
  try {
    $sid = (New-Object System.Security.Principal.NTAccount($own.Domain, $own.User)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $run = Get-ItemProperty "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    Line 'CONSOLE_USER' ($own.Domain + '\' + $own.User)
    Line 'CONSOLE_PROXY_ENABLE' $run.ProxyEnable
    Line 'CONSOLE_PROXY_SERVER' $run.ProxyServer
    Line 'CONSOLE_PAC' $run.AutoConfigURL
  } catch { Line 'CONSOLE_PROXY' $_.Exception.Message }
}
netsh winhttp show proxy | ForEach-Object { if ($_.Trim()) { Line 'WINHTTP' $_.Trim() } }

# Same probe the tshoot tile uses: GET http://example.com/ via .79:80
function Probe-Proxy([bool]$keepAlive) {
  $code = '000'; $err = ''
  try {
    $req = [Net.HttpWebRequest]::Create('http://example.com/')
    $req.Proxy = New-Object System.Net.WebProxy('http://192.168.122.79:80', $true)
    $req.Timeout = 12000
    $req.KeepAlive = $keepAlive
    $req.AllowAutoRedirect = $false
    $req.UserAgent = 'SWG-Tshoot-Debug/1.0'
    try {
      $resp = $req.GetResponse()
      $code = [int]$resp.StatusCode
      $resp.Close()
    } catch [Net.WebException] {
      $err = $_.Exception.Message
      if ($_.Exception.Response) { $code = [int]([Net.HttpWebResponse]$_.Exception.Response).StatusCode }
    }
  } catch { $err = $_.Exception.Message }
  Line ('PROXY_EXAMPLE_KEEPALIVE_' + $keepAlive) ("http=" + $code + " err=" + ($err -replace '\t|\n',' '))
}
Probe-Proxy $false
Probe-Proxy $true

Line 'DEBUG_TSHOOT_DONE' 'yes'
