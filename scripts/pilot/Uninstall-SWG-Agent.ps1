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
# Hives of users who are not signed in, loaded for this run (Mount-SWGOfflineHives).
$script:SWGMounts = @()
# Why the gateway the install and the agent recorded could not be read (Get-SWGAgentProxies), or $null.
$script:SWGGatewayProblem = $null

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
  # A user hive this run loaded is never left loaded silently: unload it, or list it, first.
  if ($script:SWGMounts.Count -gt 0) {
    try {
      Dismount-SWGOfflineHives
    } catch {
      $script:Failed.Add("Hives of users who are not signed in, loaded as HKEY_USERS\AI-SWG-Uninstall-*: unload not finished ($($_.Exception.Message)); restart the PC before those users sign in")
    }
  }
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

# A 32-bit PowerShell on a 64-bit Windows (started by a 32-bit program: the Intune agent, some RMM
# tools) reads the 32-bit WOW6432Node view of HKLM\SOFTWARE and runs the 32-bit netsh: the agent's
# machine keys, Run value and WinHTTP proxy could look absent and the run pass with them still
# there. Uninstall-SWG-Agent.bat and the MSI start the 64-bit PowerShell; any other 32-bit start
# stops here (the trap reports it, exit 1).
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
  throw "This is a 32-bit PowerShell on a 64-bit Windows, which does not see the agent's 64-bit registry keys. Run Uninstall-SWG-Agent.bat, or $env:SystemRoot\Sysnative\WindowsPowerShell\v1.0\powershell.exe."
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
# -Sid is the hive's name under HKEY_USERS: a user SID, or the temporary name of a not signed-in
# user's hive (Mount-SWGOfflineHives).
function Remove-SWGUserRootCert {
  param(
    [Parameter(Mandatory = $true)][ValidatePattern('^(S-1-(5-18|5-21-[0-9-]+|12-1-[0-9-]+)|AI-SWG-Uninstall-[0-9a-f]{32})$')][string]$Sid,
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

# A proxy value as the installer (SWG-Agent-Common.ps1 New-SWGGateway) and the agent
# (app/proxy_intent.go net.JoinHostPort) write it: host:port, an IPv6 address in brackets.
function Format-SWGProxyValue {
  param([string]$GatewayHost, [string]$GatewayPort)
  if ($GatewayHost.Contains(':') -and -not $GatewayHost.StartsWith('[')) { $GatewayHost = "[$GatewayHost]" }
  return "${GatewayHost}:${GatewayPort}"
}

# Proxy values the agent writes, only from what the install and the agent recorded; never a built-in
# address ($script:SWGDefaultGateway is not read: an older SWG-Agent-Common.ps1 holds the lab gateway
# there):
# - the gateway the installer set (Set-SWGProxyForUserAndMachine): the lab override SWG_LAB_GATEWAY,
#   and the data gateway in appliance.json in the install folder (Get-SWGApplianceInfo);
# - the gateway the agent service was last sent: runtime-status.json in the state folder
#   (pilot-connector state.RuntimeStatus gateway_host, http_port; health/reconcile.go);
# - the direct proxy the agent service last applied, recorded in HKLM\SOFTWARE\Policies\AI-SWG\Network
#   ProxyServer (network/platform_windows.go writeMachineDirectIntent) or, when it cannot write there,
#   in HKCU\SOFTWARE\AI-SWG\Network of the account it runs as: read from each loaded user hive.
# A record that is there but cannot be read, or no record at all, sets $script:SWGGatewayProblem: a
# proxy still set that matches none of these values is then not shown to be someone else's, and the
# proxy steps list it under "Could not remove" (never changed, never left silently).
function Get-SWGAgentProxies {
  param([string[]]$Sids)
  $list = @()
  $problems = @()
  $installDir = Get-SWGInstallDir
  $stateDir = Get-SWGStateDir
  if ($env:SWG_LAB_GATEWAY) {
    $list += Format-SWGProxyValue -GatewayHost $env:SWG_LAB_GATEWAY -GatewayPort $(if ($env:SWG_LAB_GATEWAY_PORT) { $env:SWG_LAB_GATEWAY_PORT } else { '80' })
  }
  if (-not (Get-Command Get-SWGApplianceInfo -ErrorAction SilentlyContinue)) {
    $problems += "the SWG-Agent-Common.ps1 this run loaded is older than appliance.json and cannot read it"
  } else {
    try {
      $info = Get-SWGApplianceInfo -Dir $installDir
      if ($info) { $list += Format-SWGProxyValue -GatewayHost $info.DataAddress -GatewayPort $info.GatewayPort }
    } catch {
      $problems += $_.Exception.Message
    }
  }
  $rsPath = Join-Path $stateDir 'runtime-status.json'
  if (Test-Path -LiteralPath $rsPath) {
    $rs = $null
    try {
      $rs = Get-Content -Raw -LiteralPath $rsPath -ErrorAction Stop | ConvertFrom-Json
    } catch {
      $problems += "$rsPath could not be read ($($_.Exception.Message))"
    }
    $gh = [string]$rs.gateway_host
    if ($gh) {
      $port = 0
      if ($gh -notmatch '^[A-Za-z0-9.:-]+$' -or -not [int]::TryParse([string]$rs.http_port, [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
        $problems += "$rsPath does not name a gateway host and port"
      } else {
        $list += Format-SWGProxyValue -GatewayHost $gh -GatewayPort ([string]$port)
      }
    }
  }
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
  $list = @($list | Select-Object -Unique)
  if ($list.Count -eq 0 -and $problems.Count -eq 0) {
    $problems += "no gateway is recorded (no appliance.json in $installDir, no gateway in $rsPath, no ProxyServer in the agent's AI-SWG Network key)"
  }
  if ($problems.Count -gt 0) { $script:SWGGatewayProblem = $problems -join '; ' }
  return $list
}

# The "Could not remove" line for a proxy that matches no recorded agent value while the record could
# not be read ($script:SWGGatewayProblem): why, and what to do.
function Get-SWGUnprovenProxyLine {
  param([string]$What, [string]$Server)
  return "$What $Server (not checked, so not removed: the gateway the install and the agent set could not be read: $($script:SWGGatewayProblem)). If $Server is this appliance's data gateway, remove it by hand (Settings > Network & internet > Proxy; WinHTTP: see Uninstall in the agent README); if it is your own proxy, keep it. Or put appliance.json from this appliance's agent package (Admin UI download) in $(Get-SWGInstallDir) and run this uninstall again."
}

# A key under HKLM in the 64-bit registry view on a 64-bit Windows (Registry64), whatever the bitness
# of this process, so WOW6432Node is never read by mistake. $null when the key is absent; the caller
# disposes the key.
function Open-SWGMachineKey {
  param([Parameter(Mandatory = $true)][string]$SubKey)
  $view = [Microsoft.Win32.RegistryView]::Default
  if ([Environment]::Is64BitOperatingSystem) { $view = [Microsoft.Win32.RegistryView]::Registry64 }
  $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
  try {
    return $base.OpenSubKey($SubKey)
  } finally {
    $base.Dispose()
  }
}

# The WinHTTP proxy server, read from the value netsh winhttp set / reset proxy writes, not from the
# text netsh prints (translated labels; on a French PC that text came out garbled). Returns '' for
# direct access (no value, or no proxy server in it) and $null when the value has another layout.
# Layout: DWORD size, DWORD counter, DWORD flags (2 = a proxy server is set), DWORD length, the
# proxy server (ASCII), then the bypass list. Read in the 64-bit view (Open-SWGMachineKey). Each
# server byte is checked before decoding: ASCII decoding would turn a byte above 127 into '?'.
function Get-SWGWinHttpProxy {
  $key = Open-SWGMachineKey -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
  if ($null -eq $key) { return '' }
  try {
    $raw = $key.GetValue('WinHttpSettings')
  } finally {
    $key.Dispose()
  }
  if ($null -eq $raw) { return '' }
  $blob = $raw -as [byte[]]
  if ($null -eq $blob -or $blob.Length -lt 16) { return $null }
  if (([BitConverter]::ToInt32($blob, 8) -band 2) -eq 0) { return '' }
  $len = [BitConverter]::ToInt32($blob, 12)
  if ($len -eq 0) { return '' }
  if ($len -lt 0 -or 16 + $len -gt $blob.Length) { return $null }
  for ($i = 16; $i -lt 16 + $len; $i++) {
    if ($blob[$i] -lt 0x21 -or $blob[$i] -gt 0x7E) { return $null }
  }
  return [System.Text.Encoding]::ASCII.GetString($blob, 16, $len)
}

# WinHTTP proxy (installer: netsh winhttp set proxy; agent: applyWinDirect): reset only while it
# still points at a value the agent writes. A customer's own WinHTTP proxy stays and is listed by
# its value; direct access is not listed (nothing is left). A value this script cannot read is a
# failure: it cannot tell whether the agent's proxy is still there.
function Reset-SWGWinHttpProxyIfAgent {
  param([string[]]$Proxies)
  $server = Get-SWGWinHttpProxy
  if ($null -eq $server) {
    $script:Failed.Add('WinHTTP proxy (not checked: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections WinHttpSettings has a layout this script does not know; check it by hand with netsh winhttp)')
    return
  }
  if ($server -eq '') { return }
  if ($Proxies -notcontains $server) {
    if ($script:SWGGatewayProblem) {
      $script:Failed.Add((Get-SWGUnprovenProxyLine -What 'WinHTTP proxy' -Server $server))
      return
    }
    $script:Left.Add("WinHTTP proxy $server (not a value the agent writes)")
    return
  }
  & netsh.exe winhttp reset proxy | Out-Null
  $after = Get-SWGWinHttpProxy
  if ($after -eq '') {
    $script:Removed.Add("WinHTTP proxy $server (reset to direct access)")
  } else {
    $script:Failed.Add("WinHTTP proxy $server (the reset did not take)")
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
    if ($script:SWGGatewayProblem) {
      $script:Failed.Add((Get-SWGUnprovenProxyLine -What "$KeyPath ProxyServer" -Server $server))
      return
    }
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

# reg.exe, returning its exit code (0 = done). Its messages are dropped: they are translated, and
# with $ErrorActionPreference Stop a redirected native error line would throw.
function Invoke-SWGReg {
  param([Parameter(Mandatory = $true)][string[]]$RegArgs)
  $ErrorActionPreference = 'Continue'
  & reg.exe @RegArgs 2>&1 | Out-Null
  return $LASTEXITCODE
}

# logman.exe, returning its exit code (0 = done). Same rule as Invoke-SWGReg: its messages are
# translated, and a redirected native error line would throw under Stop; only the code is read.
function Invoke-SWGLogman {
  param([Parameter(Mandatory = $true)][string[]]$LogmanArgs)
  $ErrorActionPreference = 'Continue'
  & logman.exe @LogmanArgs 2>&1 | Out-Null
  return $LASTEXITCODE
}

# Users who are not signed in have no hive under HKEY_USERS, yet their NTUSER.DAT keeps what the
# installer and the agent wrote while they were (proxy values, Run SWG-Agent, user Root, the
# SOFTWARE\AI-SWG fallback): Intune and the MSI run this script as SYSTEM, often with nobody signed
# in. For each real user in ProfileList (S-1-5-21-*, Entra ID S-1-12-1-*; SYSTEM and the service
# accounts are always loaded) whose hive is not loaded, load NTUSER.DAT under a new name nobody else
# uses and return that name: the per-user steps below then apply the same rules to it as to a
# loaded hive. A profile that cannot be loaded is listed as left, with the reason.
function Mount-SWGOfflineHives {
  param([string[]]$Loaded)
  $what = 'its proxy values, Run SWG-Agent, user Root certificates and SOFTWARE\AI-SWG key'
  # ProfileList in the 64-bit view: an empty list read by mistake would skip every profile silently.
  $plKey = Open-SWGMachineKey -SubKey 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
  if ($null -eq $plKey) {
    $script:Failed.Add("HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList could not be read, so users who are not signed in were not checked: $what")
    return
  }
  $paths = @{}
  try {
    foreach ($name in $plKey.GetSubKeyNames()) {
      $entry = $plKey.OpenSubKey($name)
      if ($null -eq $entry) { continue }
      try {
        $paths[$name] = [string]$entry.GetValue('ProfileImagePath')
      } finally {
        $entry.Dispose()
      }
    }
  } finally {
    $plKey.Dispose()
  }
  foreach ($sid in @($paths.Keys | Sort-Object)) {
    if ($sid -notmatch '^S-1-(5-21-[0-9-]+|12-1-[0-9-]+)$' -or $Loaded -contains $sid) { continue }
    $path = $paths[$sid]
    if (-not $path) {
      $script:Left.Add("Profile $sid not checked (user not signed in; ProfileList names no folder): $what")
      continue
    }
    $path = [Environment]::ExpandEnvironmentVariables($path)
    $dat = Join-Path $path 'NTUSER.DAT'
    if (-not (Test-Path -LiteralPath $dat -PathType Leaf)) {
      $script:Left.Add("Profile $sid ($path) not checked (user not signed in; no NTUSER.DAT): $what")
      continue
    }
    $mount = 'AI-SWG-Uninstall-' + [guid]::NewGuid().ToString('N')
    $rc = Invoke-SWGReg -RegArgs @('load', "HKU\$mount", $dat)
    if ($rc -ne 0) {
      $script:Left.Add("Profile $sid ($path) not checked (user not signed in): its NTUSER.DAT could not be loaded (reg load exit ${rc}: in use by another program, or damaged): $what")
      continue
    }
    $script:SWGMounts += [pscustomobject]@{ Sid = $sid; Path = $path; Mount = $mount }
    $mount
  }
}

# Unload the hives Mount-SWGOfflineHives loaded. A hive does not unload while a registry key in it is
# open, and PowerShell closes the keys it opened only when they are collected: collect, then retry.
# Lines about such a hive then name the profile (SID and folder), not the temporary name. A hive that
# still does not unload fails the run (Could not remove, exit 1), with what to do: until it is
# unloaded (or the PC restarts), that user cannot sign in with their own profile.
function Dismount-SWGOfflineHives {
  foreach ($m in @($script:SWGMounts)) {
    $rc = -1
    for ($try = 1; $try -le 5 -and $rc -ne 0; $try++) {
      if ($try -gt 1) { Start-Sleep -Seconds 2 }
      [GC]::Collect()
      [GC]::WaitForPendingFinalizers()
      $rc = Invoke-SWGReg -RegArgs @('unload', "HKU\$($m.Mount)")
    }
    foreach ($list in @($script:Removed, $script:Left, $script:Failed)) {
      for ($i = 0; $i -lt $list.Count; $i++) {
        if ($list[$i].Contains($m.Mount)) {
          $list[$i] = $list[$i].Replace($m.Mount, $m.Sid) + " (user not signed in, profile $($m.Path))"
        }
      }
    }
    if ($rc -ne 0) {
      $script:Failed.Add("Profile $($m.Sid) ($($m.Path)): its NTUSER.DAT is still loaded as HKEY_USERS\$($m.Mount) (reg unload exit $rc after 5 tries: a program keeps it open), so that user would sign in to a temporary profile. Restart the PC, then run this uninstall again.")
    }
  }
  $script:SWGMounts = @()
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
# From here on $sids also holds the temporary names of not signed-in users' hives, so each per-user
# step below visits them too; Dismount-SWGOfflineHives (end of step 6) unloads them.
$sids += @(Mount-SWGOfflineHives -Loaded $sids)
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

# W7 AS-10 (design E24): the endpoint activity ETW trace session (pilot-connector/internal/activity
# SessionName) outlives the service when the service is killed. With the service gone, stop it by
# name, with and without -PurgeState. Not running is the usual case (logman then exits non-zero):
# only a session still there after the stop fails the run.
$activitySession = 'Amastan-Activity'
$stopRc = Invoke-SWGLogman -LogmanArgs @('stop', $activitySession, '-ets')
if ((Invoke-SWGLogman -LogmanArgs @('query', $activitySession, '-ets')) -eq 0) {
  $script:Failed.Add("ETW trace session $activitySession (still running after logman stop, exit $stopRc)")
} elseif ($stopRc -eq 0) {
  $script:Removed.Add("ETW trace session $activitySession (stopped)")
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
# Every per-user step is done: unload the hives of users who are not signed in.
Dismount-SWGOfflineHives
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

# W7 AS-10 (design E24): the endpoint activity spool (pilot-connector/internal/activity/spool.go
# SpoolFile, QuarantineFile, and a .activity-*.tmp that a crash can leave from writeAtomic) is the
# activity recorded on this PC: personal data, not enrolment state. It goes with and without
# -PurgeState and is listed; one that stays fails the run.
$activitySpool = @('activity-spool.v1.enc', 'activity-spool.quarantine' | ForEach-Object { Join-Path $stateDir $_ })
if (Test-Path -LiteralPath $stateDir) {
  $activitySpool += @(Get-ChildItem -LiteralPath $stateDir -Filter '.activity-*.tmp' -Force -File -ErrorAction SilentlyContinue |
      ForEach-Object { $_.FullName })
}
foreach ($spool in $activitySpool) {
  if (-not (Test-Path -LiteralPath $spool)) { continue }
  if (Test-Path -LiteralPath $spool -PathType Container) {
    $script:Failed.Add("$spool (endpoint activity spool: a folder, not the agent's file; remove it by hand)")
    continue
  }
  Remove-Item -LiteralPath $spool -Force -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $spool) {
    $script:Failed.Add("$spool (endpoint activity spool; a file is in use)")
  } else {
    $script:Removed.Add("$spool (endpoint activity spool)")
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
  # The folder the installer created around it (C:\ProgramData\AI-SWG) goes only when it is named
  # AI-SWG and empty once the state folder is gone; never -Recurse, so anything else in it stays.
  $stateParent = Split-Path -Parent $stateDir
  if (-not (Test-Path -LiteralPath $stateDir) -and (Split-Path -Leaf $stateParent) -eq 'AI-SWG' -and (Test-Path -LiteralPath $stateParent) -and
    @(Get-ChildItem -LiteralPath $stateParent -Force -ErrorAction SilentlyContinue).Count -eq 0) {
    Remove-Item -LiteralPath $stateParent -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $stateParent) {
      $script:Left.Add("$stateParent (empty folder; could not be removed)")
    } else {
      $script:Removed.Add("$stateParent (empty)")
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
