# Remove the SWG Agent and undo what Install-SWG-Agent.ps1 and the running agent added to this PC.
# Run Uninstall-SWG-Agent.bat as Administrator, not this file: under the default Restricted
# execution policy Windows refuses to run this .ps1 on its own. The .bat passes -ExecutionPolicy
# Bypass for this one run (no machine policy is changed) and hands its arguments on (-PurgeState,
# -NoPause). -NoPause is for the .bat (no wait after a failure); this script never waits for a key.
#
# Each item is removed only when it is provably the agent's (rule next to each step); anything
# else stays and is printed under "Left on this PC". State under ProgramData (enrolment, device
# token) is kept unless -PurgeState. Exit code: 0 when everything the agent added is gone, 1 when
# something could not be removed or the run stopped on an error (printed under "Could not remove").
param(
  [switch]$PurgeState,
  [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
$script:Removed = New-Object System.Collections.Generic.List[string]
$script:Left = New-Object System.Collections.Generic.List[string]
$script:Failed = New-Object System.Collections.Generic.List[string]

function Write-SWGUninstallReport {
  Write-Host ''
  Write-Host 'Removed:'
  if ($script:Removed.Count -eq 0) { Write-Host '  (nothing)' }
  foreach ($line in $script:Removed) { Write-Host "  $line" }
  Write-Host 'Left on this PC:'
  if ($script:Left.Count -eq 0) { Write-Host '  (nothing)' }
  foreach ($line in $script:Left) { Write-Host "  $line" }
  if ($script:Failed.Count -gt 0) {
    Write-Host 'Could not remove:' -ForegroundColor Red
    foreach ($line in $script:Failed) { Write-Host "  $line" -ForegroundColor Red }
    Write-Host 'SWG Agent uninstall did not finish. Fix the items above and run it again.' -ForegroundColor Red
  }
}

# Any error nothing else catches (from here to the end, the shared functions included) stops the
# run: what was done so far is still reported, and the exit code is 1. Every step checks what is
# there before it acts, so running the uninstall again after a fix picks up where this run stopped.
trap {
  $where = '{0} line {1}' -f [System.IO.Path]::GetFileName("$($_.InvocationInfo.ScriptName)"), $_.InvocationInfo.ScriptLineNumber
  $script:Failed.Add("The uninstall stopped early ($where): $($_.Exception.Message) Later steps did not run.")
  Write-SWGUninstallReport
  exit 1
}

$common = Join-Path $PSScriptRoot 'SWG-Agent-Common.ps1'
if (Test-Path (Join-Path 'C:\Program Files\AI-SWG' 'SWG-Agent-Common.ps1')) {
  $common = Join-Path 'C:\Program Files\AI-SWG' 'SWG-Agent-Common.ps1'
}
. $common

if (-not (Test-SWGAdmin)) {
  throw 'Run Uninstall-SWG-Agent.bat as Administrator.'
}

# Appliance CA names (scripts/runtime/certmgmt/crypto.py APPLIANCE_CA_CN, INTERCEPTION_CA_CN,
# LEGACY_PILOT_CA_CN). Used only to LIST certificates that stay: an operator can stage a CA under
# any name, and a name is no proof that this install added a certificate.
$script:SWGCANames = @('Amastan Appliance CA', 'Amastan Interception CA', 'AI-SWG Pilot CA')

# SHA-1 thumbprints (the key of a certificate in a Windows store) of every certificate in the given
# PEM files. A missing or unreadable file adds nothing.
function Get-SWGPemThumbprints {
  param([string[]]$Paths)
  $thumbs = @()
  foreach ($path in $Paths) {
    if (-not (Test-Path -LiteralPath $path)) { continue }
    try {
      $text = [System.IO.File]::ReadAllText($path)
    } catch {
      continue
    }
    foreach ($m in [regex]::Matches($text, '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')) {
      try {
        $der = [Convert]::FromBase64String($m.Groups[1].Value)
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
        $thumbs += $cert.Thumbprint.ToUpperInvariant()
      } catch {}
    }
  }
  return @($thumbs | Select-Object -Unique)
}

# Remove one certificate, by SHA-1 thumbprint, from the local machine's own registry store
# HKLM\SOFTWARE\Microsoft\SystemCertificates\<Store>\Certificates\<thumbprint>: where certutil
# -addstore <Store> (installer) and the agent's certutil -addstore Root put it. A copy that a GPO
# (Policies store) or the enterprise store holds is not touched.
function Remove-SWGMachineCert {
  param(
    [Parameter(Mandatory = $true)][ValidateSet('Root', 'TrustedPublisher')][string]$Store,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Thumbprint
  )
  $key = "HKLM:\SOFTWARE\Microsoft\SystemCertificates\$Store\Certificates\$Thumbprint"
  if (-not (Test-Path -LiteralPath $key)) { return }
  try {
    Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction Stop
  } catch {}
  if (Test-Path -LiteralPath $key) {
    $script:Failed.Add("$Store certificate $Thumbprint (still in the machine store)")
  } else {
    $script:Removed.Add("$Store certificate $Thumbprint")
  }
}

# Remove one certificate, by SHA-1 thumbprint, from the Root store of one loaded user hive:
# HKU\<sid>\Software\Microsoft\SystemCertificates\Root\Certificates\<thumbprint>, where the agent's CA
# install puts it when the machine store refuses it (pilot-connector/internal/ca/install_windows.go:
# certutil -addstore -user Root, as whoever ran it). Done in the registry: certutil -delstore -user
# reaches only the account that runs it, and a user Root delete can ask for a confirmation click.
function Remove-SWGUserRootCert {
  param(
    [Parameter(Mandatory = $true)][ValidatePattern('^S-1-(5-18|5-21-[0-9-]+|12-1-[0-9-]+)$')][string]$Sid,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Thumbprint
  )
  $key = "Registry::HKEY_USERS\$Sid\Software\Microsoft\SystemCertificates\Root\Certificates\$Thumbprint"
  if (-not (Test-Path -LiteralPath $key)) { return }
  try {
    Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction Stop
  } catch {}
  if (Test-Path -LiteralPath $key) {
    $script:Failed.Add("Root certificate $Thumbprint of user $Sid (still in the user store)")
  } else {
    $script:Removed.Add("Root certificate $Thumbprint of user $Sid")
  }
}

# List (never remove) certificates of a machine store that an appliance CA name marks but no file
# of this install names: left by an earlier install, an operator-named CA or an old interception CA.
function Add-SWGCertsLeft {
  param([string]$Store, [string[]]$Ours)
  $simple = [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName
  foreach ($c in @(Get-ChildItem -Path "Cert:\LocalMachine\$Store" -ErrorAction SilentlyContinue)) {
    if ($Ours -contains $c.Thumbprint) { continue }
    $subjectCN = $c.GetNameInfo($simple, $false)
    $issuerCN = $c.GetNameInfo($simple, $true)
    if (($script:SWGCANames -contains $subjectCN) -or ($script:SWGCANames -contains $issuerCN)) {
      $script:Left.Add("$Store certificate $($c.Thumbprint) '$($c.Subject)': no file of this install names it (an earlier install or CA change?); remove it by thumbprint if this PC no longer uses that appliance")
    }
  }
}

# The same list for the Root store of each loaded user hive. The registry Blob of a certificate is
# what certutil stored (a serialized certificate, which X509Certificate2 reads); one it cannot read
# is skipped.
function Add-SWGUserRootCertsLeft {
  param([string[]]$Sids, [string[]]$Ours)
  $simple = [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName
  foreach ($sid in $Sids) {
    $store = "Registry::HKEY_USERS\$sid\Software\Microsoft\SystemCertificates\Root\Certificates"
    foreach ($k in @(Get-ChildItem -LiteralPath $store -ErrorAction SilentlyContinue)) {
      $thumb = $k.PSChildName.ToUpperInvariant()
      if ($Ours -contains $thumb) { continue }
      try {
        $blob = [byte[]](Get-ItemProperty -LiteralPath $k.PSPath -Name Blob -ErrorAction Stop).Blob
        $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($blob)
      } catch {
        continue
      }
      $subjectCN = $c.GetNameInfo($simple, $false)
      $issuerCN = $c.GetNameInfo($simple, $true)
      if (($script:SWGCANames -contains $subjectCN) -or ($script:SWGCANames -contains $issuerCN)) {
        $script:Left.Add("Root certificate $thumb '$($c.Subject)' of user ${sid}: no file of this install names it; remove it by thumbprint if this PC no longer uses that appliance")
      }
    }
  }
}

# Proxy values the agent writes: the installer gateway (SWG-Agent-Common.ps1
# Set-SWGProxyForUserAndMachine) and the direct proxy the agent service last applied, which it
# records in HKLM\SOFTWARE\Policies\AI-SWG\Network ProxyServer (network/platform_windows.go
# writeMachineDirectIntent) or, when it cannot write there, in HKCU\SOFTWARE\AI-SWG\Network of the
# account it runs as: read from each loaded user hive.
function Get-SWGAgentProxies {
  param([string[]]$Sids)
  $list = @('{0}:{1}' -f $script:SWGDefaultGateway, $script:SWGDefaultGatewayPort)
  $keys = @('HKLM:\SOFTWARE\Policies\AI-SWG\Network')
  foreach ($sid in $Sids) {
    $keys += "Registry::HKEY_USERS\$sid\SOFTWARE\AI-SWG\Network"
  }
  foreach ($k in $keys) {
    $intent = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    if ($intent -and $intent.ProxyServer) {
      $list += [string]$intent.ProxyServer
    }
  }
  return @($list | Select-Object -Unique)
}

# True when the output of "netsh winhttp show proxy" names one of $Proxies as the proxy server.
# The labels are translated (French PCs); the value is not: a line ending in ": <value>" matches.
function Test-SWGWinHttpProxyIs {
  param([string[]]$Lines, [string[]]$Proxies)
  foreach ($line in $Lines) {
    foreach ($p in $Proxies) {
      if ($p -and ("$line" -match (':\s*' + [regex]::Escape($p) + '\s*$'))) { return $true }
    }
  }
  return $false
}

# WinHTTP proxy (installer: netsh winhttp set proxy; agent: applyWinDirect): reset only while it
# still points at a value the agent writes. A customer's own WinHTTP proxy stays.
function Reset-SWGWinHttpProxyIfAgent {
  param([string[]]$Proxies)
  $lines = @(& netsh.exe winhttp show proxy)
  if (-not (Test-SWGWinHttpProxyIs -Lines $lines -Proxies $Proxies)) {
    $shown = (@($lines | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' ')
    $script:Left.Add("WinHTTP proxy left as is (not a value the agent writes): $shown")
    return
  }
  & netsh.exe winhttp reset proxy | Out-Null
  $after = @(& netsh.exe winhttp show proxy)
  if (Test-SWGWinHttpProxyIs -Lines $after -Proxies $Proxies) {
    $script:Failed.Add('WinHTTP proxy (the reset did not take: it still points at the agent gateway)')
  } else {
    $script:Removed.Add('WinHTTP proxy (reset to direct access)')
  }
}

# Undo, on one Internet Settings key, the values Set-SWGProxyOnKey (SWG-Agent-Common.ps1) and the
# agent (applyAllUsersDirect / applyHKCUDirect) write, only while its ProxyServer is still one of
# the agent's values. A Policies key gets its values removed (a policy value 0 would still be a
# policy); a normal key gets ProxyEnable back to 0.
function Undo-SWGProxyOnKey {
  param(
    [Parameter(Mandatory = $true)][string]$KeyPath,
    [string[]]$Proxies,
    [switch]$Policy
  )
  $props = Get-ItemProperty -LiteralPath $KeyPath -ErrorAction SilentlyContinue
  if (-not $props) { return }
  $server = [string]$props.ProxyServer
  if (-not $server) { return }
  if ($Proxies -notcontains $server) {
    $script:Left.Add("$KeyPath ProxyServer=$server (not a value the agent writes)")
    return
  }
  try {
    Remove-ItemProperty -LiteralPath $KeyPath -Name ProxyServer -ErrorAction Stop
    if ($null -ne $props.ProxyOverride) {
      Remove-ItemProperty -LiteralPath $KeyPath -Name ProxyOverride -ErrorAction Stop
    }
    if ($null -ne $props.AutoDetect -and ($props.AutoDetect -as [int]) -eq 0) {
      Remove-ItemProperty -LiteralPath $KeyPath -Name AutoDetect -ErrorAction Stop
    }
    if (($props.ProxyEnable -as [int]) -eq 1) {
      if ($Policy) {
        Remove-ItemProperty -LiteralPath $KeyPath -Name ProxyEnable -ErrorAction Stop
      } else {
        Set-ItemProperty -LiteralPath $KeyPath -Name ProxyEnable -Value 0 -Type DWord -ErrorAction Stop
      }
    }
    $script:Removed.Add("$KeyPath proxy $server")
  } catch {
    $script:Failed.Add("$KeyPath proxy $server ($($_.Exception.Message))")
  }
}

# Loaded user hives: logged-on users (local / domain S-1-5-21-*, Entra ID S-1-12-1-*) and SYSTEM
# (the agent service's HKCU). The agent writes every loaded S-1-5-21-* hive; the installer the
# elevated account and the interactive user, both loaded while they are logged on.
function Get-SWGUserHiveSids {
  $sids = @()
  foreach ($k in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
    if ($k.PSChildName -match '^S-1-(5-18|5-21-[0-9-]+|12-1-[0-9-]+)$') {
      $sids += $k.PSChildName
    }
  }
  return $sids
}

# --- 1. What the agent added, read before anything is deleted ---------------------------------------
$dir = Get-SWGInstallDir
$stateDir = Get-SWGStateDir
# CAs in Root: the bundle CA the installer trusts (Install-SWG-Agent.ps1: certutil -addstore Root
# $ca and install-ca --system) and the CAs the agent trusts itself (trust/enforcer.go applyLive /
# writeNext / installInterception / writeNextInterception, app/ca_rotation.go promoteNextCA).
$rootFiles = @(
  (Join-Path $dir 'ca.crt'),
  (Join-Path $stateDir 'appliance-ca.crt'),
  (Join-Path $stateDir 'appliance-ca-next.crt'),
  (Join-Path $stateDir 'interception-ca.crt'),
  (Join-Path $stateDir 'interception-ca-next.crt')
)
$rootThumbs = @(Get-SWGPemThumbprints -Paths $rootFiles)
# The code-signing leaf in TrustedPublisher (Install-SWG-Agent.ps1, Update-SWG-Agent-InPlace.ps1).
$leafThumbs = @(Get-SWGPemThumbprints -Paths @((Join-Path $dir 'codesign-leaf.crt')))
$sids = @(Get-SWGUserHiveSids)
$agentProxies = @(Get-SWGAgentProxies -Sids $sids)
$intent = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\AI-SWG\Network' -ErrorAction SilentlyContinue

# --- 2. Processes, service ---------------------------------------------------------------------------
Get-Process -Name SWG-Agent, SWG-Agent-Service, SWG-Agent-CLI, pilot-tray -ErrorAction SilentlyContinue |
  Stop-Process -Force -ErrorAction SilentlyContinue

$svc = Get-Service -Name 'SWGAgent' -ErrorAction SilentlyContinue
if ($svc) {
  if ($svc.Status -eq 'Running') {
    & sc.exe stop SWGAgent | Out-Null
    Start-Sleep -Seconds 2
  }
  & sc.exe delete SWGAgent | Out-Null
  if ($LASTEXITCODE -eq 0) {
    $script:Removed.Add('Service SWGAgent')
  } else {
    $script:Failed.Add("Service SWGAgent (sc delete exit $LASTEXITCODE)")
  }
}

# --- 3. Scheduled tasks the product creates -----------------------------------------------------------
# 'SWG Agent' and 'SWG Agent Tray <user>' (SWG-Agent-Common.ps1 Register-SWGTrayLogonTask /
# Register-SWGTrayUserPersistence), 'SWG Lab Proxy' (Install-SWG-Agent.ps1), 'SWG-RBI-Launch' (the
# agent service: pilot-connector/internal/engine/rbiopen/open_windows.go), and the older 'SWG Agent
# Tray' / 'AI-SWG Pilot Tray'. Tasks that only lab scripts create are not the product's.
$productTasks = @('SWG Agent', 'SWG Lab Proxy', 'SWG-RBI-Launch', 'AI-SWG Pilot Tray')
$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    ($productTasks -contains $_.TaskName) -or ($_.TaskName -like 'SWG Agent Tray*') })
foreach ($t in $tasks) {
  try {
    Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction Stop
    $script:Removed.Add("Scheduled task $($t.TaskPath)$($t.TaskName)")
  } catch {
    $script:Failed.Add("Scheduled task $($t.TaskPath)$($t.TaskName) ($($_.Exception.Message))")
  }
}

# --- 4. Run values, shortcuts, firewall rules ---------------------------------------------------------
# Run value SWG-Agent: HKLM (Install-SWG-Agent.ps1) and each logged-on user (SWG-Agent-Common.ps1
# Register-SWGTrayUserPersistence).
$runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')
foreach ($sid in $sids) {
  $runKeys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run"
}
foreach ($k in $runKeys) {
  if ($null -eq (Get-ItemProperty -LiteralPath $k -Name 'SWG-Agent' -ErrorAction SilentlyContinue)) { continue }
  try {
    Remove-ItemProperty -LiteralPath $k -Name 'SWG-Agent' -ErrorAction Stop
    $script:Removed.Add("$k SWG-Agent")
  } catch {
    $script:Failed.Add("$k SWG-Agent ($($_.Exception.Message))")
  }
}

Remove-SWGAgentShortcuts

# Soft anti-bypass: remove Amastan Windows Firewall rules if present.
foreach ($name in @(
  'Amastan-SWG-AllowApplianceTCP',
  'Amastan-SWG-AllowDNS-UDP',
  'Amastan-SWG-AllowDNS-TCP',
  'Amastan-SWG-BlockHTTP',
  'Amastan-SWG-BlockHTTPS',
  'Amastan-SWG-BlockDNS-UDP',
  'Amastan-SWG-BlockDNS-TCP',
  'Amastan-SWG-BlockHTTP-v6',
  'Amastan-SWG-BlockHTTPS-v6',
  'Amastan-SWG-BlockDNS-UDP-v6',
  'Amastan-SWG-BlockDNS-TCP-v6'
)) {
  cmd /c "netsh advfirewall firewall delete rule name=`"$name`" >nul 2>&1"
}
Remove-Item -Path 'HKLM:\SOFTWARE\AI-SWG\Firewall' -Recurse -Force -ErrorAction SilentlyContinue

# --- 5. Trust: only the certificates this install's files name (by SHA-1 thumbprint) -----------------
foreach ($t in $rootThumbs) { Remove-SWGMachineCert -Store 'Root' -Thumbprint $t }
foreach ($t in $leafThumbs) { Remove-SWGMachineCert -Store 'TrustedPublisher' -Thumbprint $t }
# The agent's CA install falls back to the user Root store: the same thumbprints, in each loaded hive.
foreach ($sid in $sids) {
  foreach ($t in $rootThumbs) { Remove-SWGUserRootCert -Sid $sid -Thumbprint $t }
}
Add-SWGCertsLeft -Store 'Root' -Ours $rootThumbs
Add-SWGCertsLeft -Store 'TrustedPublisher' -Ours $leafThumbs
Add-SWGUserRootCertsLeft -Sids $sids -Ours $rootThumbs

# --- 6. Proxy: only while it still points at a value the agent writes ---------------------------------
Reset-SWGWinHttpProxyIfAgent -Proxies $agentProxies
Undo-SWGProxyOnKey -KeyPath 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxies $agentProxies
Undo-SWGProxyOnKey -KeyPath 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxies $agentProxies -Policy
foreach ($sid in $sids) {
  Undo-SWGProxyOnKey -KeyPath "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Proxies $agentProxies
  Undo-SWGProxyOnKey -KeyPath "Registry::HKEY_USERS\$sid\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" -Proxies $agentProxies -Policy
}
# Profiles whose hive is not loaded (user not logged on) cannot be read without loading it.
$profileList = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
foreach ($p in @(Get-ChildItem -LiteralPath $profileList -ErrorAction SilentlyContinue)) {
  if ($p.PSChildName -match '^S-1-(5-21-[0-9-]+|12-1-[0-9-]+)$' -and $sids -notcontains $p.PSChildName) {
    $script:Left.Add("Profile $($p.PSChildName) not checked (user not logged on): its proxy values, user Root certificates and SOFTWARE\AI-SWG key")
  }
}
# The agent's lock on proxy changes (applyProxyLock) cannot be told from a customer GPO: listed only.
if ($intent -and ($intent.LockUserChanges -as [int]) -eq 1) {
  $lock = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Control Panel' -ErrorAction SilentlyContinue
  if ($lock -and ($lock.Proxy -as [int]) -eq 1) {
    $script:Left.Add('HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Control Panel Proxy=1 (the agent or a GPO locked proxy changes)')
  }
}
# The agent's own policy keys (network and DNS intent, named AI-SWG).
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\AI-SWG') {
  Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\AI-SWG' -Recurse -Force -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\AI-SWG') {
    $script:Failed.Add('HKLM:\SOFTWARE\Policies\AI-SWG')
  } else {
    $script:Removed.Add('HKLM:\SOFTWARE\Policies\AI-SWG')
  }
}
# The same intent where the agent writes it when the Policies key refuses it: HKCU\SOFTWARE\AI-SWG
# (Network and DNS) of the account it runs as (network/platform_windows.go writeMachineDirectIntent,
# writeMachinePACIntent; dns/platform_windows.go applyWinDNS). Its ProxyServer was read in step 1.
foreach ($sid in $sids) {
  $userKey = "Registry::HKEY_USERS\$sid\SOFTWARE\AI-SWG"
  if (-not (Test-Path -LiteralPath $userKey)) { continue }
  Remove-Item -LiteralPath $userKey -Recurse -Force -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $userKey) {
    $script:Failed.Add($userKey)
  } else {
    $script:Removed.Add($userKey)
  }
}
# Machine variable the installer sets (Install-SWG-Agent.ps1, Enroll-SWG-Agent.ps1).
if ($null -ne [Environment]::GetEnvironmentVariable('PILOT_STATE_DIR', 'Machine')) {
  [Environment]::SetEnvironmentVariable('PILOT_STATE_DIR', $null, 'Machine')
  $script:Removed.Add('Machine environment variable PILOT_STATE_DIR')
}

# --- 7. Files ------------------------------------------------------------------------------------------
if (Test-Path -LiteralPath $dir) {
  Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $dir) {
    $script:Failed.Add("$dir (a file is in use or a window is open in it)")
  } else {
    $script:Removed.Add($dir)
  }
}

if ($PurgeState) {
  if (Test-Path -LiteralPath $stateDir) {
    Remove-Item -LiteralPath $stateDir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $stateDir) {
      $script:Failed.Add("$stateDir (a file is in use)")
    } else {
      $script:Removed.Add("$stateDir (enrolment state and device token)")
    }
  }
}
if (-not $PurgeState -and (Test-Path -LiteralPath $stateDir)) {
  $script:Left.Add("$stateDir (enrolment state and device token; run with -PurgeState to remove)")
}

# --- 8. Report -----------------------------------------------------------------------------------------
Write-SWGUninstallReport
if ($script:Failed.Count -gt 0) {
  exit 1
}
Write-Host 'SWG Agent uninstalled.' -ForegroundColor Green
if (-not $PurgeState) {
  Write-Host 'Enrollment state kept in C:\ProgramData\AI-SWG\pilot (use -PurgeState to wipe).'
}
exit 0
