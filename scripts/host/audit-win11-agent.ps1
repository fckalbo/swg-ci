$ErrorActionPreference = 'Continue'
function Line($k, $v) { Write-Output ("$k=" + $v) }

$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
Line 'HOSTNAME' $cs.Name
Line 'DOMAIN' $cs.Domain
Line 'PART_OF_DOMAIN' $cs.PartOfDomain
Line 'OS' ($os.Caption + ' ' + $os.Version)
Line 'BOOT' $os.LastBootUpTime.ToString('s')
Line 'NOW' (Get-Date).ToString('s')
Line 'UPTIME_MIN' ([int]((Get-Date) - $os.LastBootUpTime).TotalMinutes)

$svc = Get-Service SWGAgent -ErrorAction SilentlyContinue
Line 'SERVICE' $(if ($svc) { $svc.Status.ToString() } else { 'missing' })
Line 'SERVICE_START' $(if ($svc) { $svc.StartType } else { 'missing' })
$wmi = Get-CimInstance Win32_Service -Filter "Name='SWGAgent'" -ErrorAction SilentlyContinue
if ($wmi) {
  Line 'SERVICE_PATH' $wmi.PathName
  Line 'SERVICE_USER' $wmi.StartName
}

$trays = @(Get-CimInstance Win32_Process -Filter "Name = 'SWG-Agent.exe'" -ErrorAction SilentlyContinue)
$svcs = @(Get-CimInstance Win32_Process -Filter "Name = 'SWG-Agent-Service.exe'" -ErrorAction SilentlyContinue)
Line 'TRAY_COUNT' $trays.Count
foreach ($p in $trays) { Line 'TRAY' ("pid=" + $p.ProcessId + " session=" + $p.SessionId) }
Line 'SERVICE_PROC' $(if ($svcs) { 'pid=' + $svcs[0].ProcessId + ' session=' + $svcs[0].SessionId } else { 'missing' })

$bins = @(
  'C:\Program Files\AI-SWG\SWG-Agent.exe',
  'C:\Program Files\AI-SWG\SWG-Agent-Service.exe',
  'C:\Program Files\AI-SWG\SWG-Agent-CLI.exe'
)
foreach ($b in $bins) {
  $sig = Get-AuthenticodeSignature $b -ErrorAction SilentlyContinue
  Line ('SIGN_' + [IO.Path]::GetFileNameWithoutExtension($b)) $sig.Status.ToString()
}

$hk = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name SWG-Agent -ErrorAction SilentlyContinue
Line 'HKLM_RUN' $(if ($hk) { $hk.'SWG-Agent' } else { 'missing' })
$hkcu = @()
Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
  $own = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
  if (-not $own.User) { return }
  try {
    $sid = (New-Object System.Security.Principal.NTAccount($own.Domain, $own.User)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $run = Get-ItemProperty "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run" -Name SWG-Agent -ErrorAction SilentlyContinue
    $hkcu += ("{0}\{1}={2}" -f $own.Domain, $own.User, $(if ($run) { $run.'SWG-Agent' } else { 'missing' }))
  } catch {}
}
Line 'HKCU_RUN' $(if ($hkcu) { $hkcu -join '; ' } else { 'none' })
$task = Get-ScheduledTask -TaskName 'SWG Agent' -ErrorAction SilentlyContinue
if ($task) {
  Line 'TASK' ($task.State.ToString() + ' delay=' + $task.Triggers[0].Delay + ' runlevel=' + $task.Principal.RunLevel + ' logon=' + $task.Principal.LogonType)
} else { Line 'TASK' 'missing' }
$userTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'SWG Agent Tray*' } | ForEach-Object {
  $_.TaskName + ' state=' + $_.State + ' delay=' + $_.Triggers[0].Delay + ' logon=' + $_.Principal.LogonType + ' run=' + $_.Principal.RunLevel
})
Line 'USER_TASKS' $(if ($userTasks) { $userTasks -join ' | ' } else { 'none' })
Line 'STARTUP_LNK' (Test-Path ([Environment]::GetFolderPath('CommonStartup') + '\Amastan Agent.lnk'))
Line 'DESKTOP_LNK' (Test-Path ([Environment]::GetFolderPath('CommonDesktopDirectory') + '\Amastan Agent.lnk'))
Line 'PIPE' (Test-Path '\\.\pipe\swg-agent')

$log = 'C:\ProgramData\AI-SWG\pilot\user\tray.log'
Line 'TRAY_LOG_EXISTS' (Test-Path $log)
if (Test-Path $log) { Get-Content $log -Tail 10 | ForEach-Object { Line 'TRAY_LOG' $_ } }

$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
Line 'PROXY_ENABLE' $inet.ProxyEnable
Line 'PROXY_SERVER' $inet.ProxyServer
Line 'PAC' $inet.AutoConfigURL
Line 'PAC_FILE' (Test-Path 'C:\ProgramData\AI-SWG\pilot\proxy.pac')
$fail = (sc.exe qfailure SWGAgent 2>$null | Out-String)
Line 'SERVICE_FAILURE' $(if ($fail -match '5000|RESTART|REDÉMARR|REDEMARR|RESET|RÉINIT') { ($fail.Trim() -replace '\s+', ' ') } else { 'none raw=' + ($fail.Trim() -replace '\s+', ' ') })
$lock = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Control Panel' -Name Proxy -ErrorAction SilentlyContinue
Line 'PROXY_LOCK' $(if ($null -ne $lock) { $lock.Proxy } else { 'missing' })
netsh winhttp show proxy | ForEach-Object { if ($_.Trim()) { Line 'WINHTTP' $_.Trim() } }

$caFile = Test-Path 'C:\Program Files\AI-SWG\ca.crt'
Line 'CA_FILE' $caFile
$dns = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\AI-SWG\DNS' -ErrorAction SilentlyContinue
if ($dns) {
  Line 'NRPT' ('Mode=' + $dns.Mode + ' AppliedMode=' + $dns.AppliedMode + ' NRPTApplied=' + $dns.NRPTApplied + ' Resolver=' + $dns.ResolverHost)
  Line 'DNS_MODE' $(if ($dns.AppliedMode) { $dns.AppliedMode } else { $dns.Mode })
} else { Line 'NRPT' 'no HKLM Policies AI-SWG DNS'; Line 'DNS_MODE' 'none' }

$job = 'C:\ProgramData\AI-SWG\pilot\software-job.json'
if (Test-Path $job) { Line 'JOB' ((Get-Content $job -Raw) -replace "`r|`n", '') } else { Line 'JOB' 'missing' }
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -match 'Chrome|Firefox|Brave|Mozilla Firefox' -and $_.DisplayName -notmatch 'Maintenance|WebView' } |
  ForEach-Object { Line 'BROWSER' ($_.DisplayName + ' | ' + $_.DisplayVersion) }

$chromePol = Get-Item 'HKLM:\SOFTWARE\Policies\Google\Chrome' -ErrorAction SilentlyContinue
$ffPol = Get-Item 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox' -ErrorAction SilentlyContinue
$edgePol = Get-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -ErrorAction SilentlyContinue
$bravePol = Get-Item 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave' -ErrorAction SilentlyContinue
Line 'HKLM_CHROME_POLICY' $(if ($chromePol) { ($chromePol.Property -join ',') } else { 'missing' })
Line 'HKLM_FIREFOX_POLICY' $(if ($ffPol) { ($ffPol.Property -join ',') } else { 'missing' })
Line 'HKLM_EDGE_POLICY' $(if ($edgePol) { ($edgePol.Property -join ',') } else { 'missing' })
Line 'HKLM_BRAVE_POLICY' $(if ($bravePol) { ($bravePol.Property -join ',') } else { 'missing' })
Line 'BROWSER_KEYS_PRESENT' ([bool]($chromePol -or $ffPol -or $edgePol -or $bravePol))

$swgRoots = @()
$testCA = 'absent'
$store = & certutil -store Root 2>$null | Out-String
if ($store -match 'Browser GUI Test CA') { $testCA = 'present' }
[regex]::Matches($store, '(?m)^\s*Issuer:\s*(.+)$') | ForEach-Object { $_.Groups[1].Value } | Out-Null
$cnMatches = [regex]::Matches($store, 'CN=([^,\r\n]+)')
foreach ($m in $cnMatches) {
  $cn = $m.Groups[1].Value
  if ($cn -match 'AI-SWG|SWG Pilot|Browser GUI Test CA') { $swgRoots += $cn }
}
$swgRoots = $swgRoots | Select-Object -Unique
Line 'SWG_ROOTS' $(if ($swgRoots) { $swgRoots -join ' | ' } else { 'none' })
Line 'TEST_CA' $testCA
Line 'SWG_ROOT_COUNT' @($swgRoots | Where-Object { $_ -notmatch 'Browser GUI Test CA' }).Count

$rt = 'C:\ProgramData\AI-SWG\pilot\runtime-status.json'
if (Test-Path $rt) { Line 'RUNTIME_STATUS' ((Get-Content $rt -Raw) -replace "`r|`n", ' ') } else { Line 'RUNTIME_STATUS' 'missing' }

$env:PILOT_STATE_DIR = 'C:\ProgramData\AI-SWG\pilot'
& 'C:\Program Files\AI-SWG\SWG-Agent-CLI.exe' status 2>&1 | ForEach-Object { Line 'STATUS' $_ }

try {
  $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'swg-agent', [System.IO.Pipes.PipeDirection]::InOut)
  $pipe.Connect(5000)
  $w = New-Object System.IO.StreamWriter($pipe); $w.AutoFlush = $true
  $r = New-Object System.IO.StreamReader($pipe)
  $w.WriteLine('{"type":"health.get","id":"h1"}')
  Line 'HEALTH' $r.ReadLine()
  $w.WriteLine('{"type":"software.get","id":"s1"}')
  Line 'SOFTWARE' $r.ReadLine()
  $pipe.Dispose()
} catch { Line 'PIPE_ERR' $_.Exception.Message }

Get-ChildItem 'C:\ProgramData\AI-SWG\pilot' -ErrorAction SilentlyContinue | ForEach-Object { Line 'STATEFILE' ($_.Name + ' ' + $_.Length) }
Write-Output AUDIT_DONE
