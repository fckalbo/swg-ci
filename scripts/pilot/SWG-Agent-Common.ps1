# Shared install/enroll/verify helpers. Dot-source from other SWG Agent scripts.
# Do not run this file directly.

$script:SWGInstallDir = 'C:\Program Files\AI-SWG'
$script:SWGStateDir = 'C:\ProgramData\AI-SWG\pilot'
$script:SWGServiceName = 'SWGAgent'
$script:SWGServiceDisplay = 'Amastan Endpoint Agent'
# W6F-INSTALL-R4: no built-in gateway. The Windows proxy is the data gateway the package names
# (appliance.json, written by the appliance download from SWG_DATA_IP) or a lab override
# (SWG_LAB_GATEWAY, port SWG_LAB_GATEWAY_PORT, default 80). With neither, the install sets no proxy:
# the agent applies proxy_mode=direct from desired state after enrolment (frozen baseline).
$script:SWGDefaultGateway = $(if ($env:SWG_LAB_GATEWAY) { $env:SWG_LAB_GATEWAY } else { '' })
$script:SWGDefaultGatewayPort = $(if ($env:SWG_LAB_GATEWAY_PORT) { $env:SWG_LAB_GATEWAY_PORT } else { '80' })
# Bypass list: local names and loopback; Set-SWGProxyForUserAndMachine adds the gateway's address.
$script:SWGProxyOverride = '<local>;localhost;127.*'
$script:SWGApplianceFile = 'appliance.json'
# W6F-INSTALL-R5 (F-227): the service trusts state.json (the enrolment, the appliance pin), so only
# SYSTEM and Administrators may write the state folder and its parent; Users (BU) read them. OW
# (OWNER RIGHTS) takes the implicit WRITE_DAC away from an owner, such as a user who created the
# folder before the install. The interactive user's own files (the tray's open-ui request,
# tray.log) go in one subfolder, 'user', the only place there a user can write; the service reads
# nothing from it. pilot-connector internal/tray/paths.go UserDirName must be the same name.
$script:SWGStateDirSddl = 'D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)(A;OICI;FRFX;;;OW)'
$script:SWGStateFileSddl = 'D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)(A;;FRFX;;;OW)'
$script:SWGUserDirName = 'user'
$script:SWGUserDirSddl = 'D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;SDFRFWFX;;;BU)'

function Get-SWGInstallDir { $script:SWGInstallDir }
function Get-SWGStateDir { $script:SWGStateDir }
function Get-SWGUserDir { Join-Path $script:SWGStateDir $script:SWGUserDirName }

# W6F-INSTALL-R5: replace the DACL of an agent folder or file with Sddl (protected: nothing inherited
# from ProgramData). A link (reparse point) is refused: it may point anywhere, and the ACL would
# follow it.
function Set-SWGPathSddl {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Sddl)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "$Path is a link (reparse point), not the agent's own folder or file. Remove it, then install again."
    }
    if ($item.PSIsContainer) {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
    } else {
        $acl = New-Object System.Security.AccessControl.FileSecurity
    }
    $acl.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    $acl.SetAccessRuleProtection($true, $false)
    $item.SetAccessControl($acl)
}

# W6F-INSTALL-R5: why Path is not locked as the state folder must be (inheritance off; nobody but
# SYSTEM and Administrators may write, delete or change its ACL), or $null when it is. Read back
# from the disk: a lock that cannot be shown is not there.
function Get-SWGPathLockProblem {
    param([Parameter(Mandatory = $true)][string]$Path)
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) {
        return "$Path still inherits its ACL"
    }
    # WriteData, AppendData, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes,
    # Delete, ChangePermissions, TakeOwnership, GENERIC_ALL, GENERIC_WRITE.
    $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $sid = $r.IdentityReference.Value
        if ($r.AccessControlType -eq 'Allow' -and $sid -notin @('S-1-5-18', 'S-1-5-32-544') -and ([int]$r.FileSystemRights -band $writeMask)) {
            return "$Path lets $sid write ($($r.FileSystemRights))"
        }
    }
    return $null
}

# W6F-INSTALL-R5 (F-227): lock the state folder before anything writes state.json. Its parent and
# the folder: SYSTEM and Administrators full, Users read; state.json too when it is already there
# (an upgrade). The 'user' subfolder: Users may also write (the tray's own files). Throws unless
# the lock reads back from the disk.
function Protect-SWGStateDir {
    $parent = Split-Path -Parent $script:SWGStateDir
    foreach ($d in @($parent, $script:SWGStateDir)) {
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        Set-SWGPathSddl -Path $d -Sddl $script:SWGStateDirSddl
    }
    $userDir = Get-SWGUserDir
    New-Item -ItemType Directory -Force -Path $userDir | Out-Null
    Set-SWGPathSddl -Path $userDir -Sddl $script:SWGUserDirSddl
    $stateFile = Join-Path $script:SWGStateDir 'state.json'
    $locked = @($parent, $script:SWGStateDir)
    if (Test-Path -LiteralPath $stateFile) {
        Set-SWGPathSddl -Path $stateFile -Sddl $script:SWGStateFileSddl
        $locked += $stateFile
    }
    foreach ($p in $locked) {
        $problem = Get-SWGPathLockProblem -Path $p
        if ($problem) {
            throw "The agent state is not locked: $problem."
        }
    }
}

# F-117: one-line package version from Dir\SWG-Agent.version. $null when the file is absent.
function Get-SWGAgentPackageVersion {
    param([Parameter(Mandatory = $true)][string]$Dir)
    $path = Join-Path $Dir 'SWG-Agent.version'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try {
        $line = Get-Content -LiteralPath $path -TotalCount 1 -ErrorAction Stop
    } catch {
        throw "Cannot read agent version file $path : $_"
    }
    if ($null -eq $line) { return '' }
    return ([string]$line).Trim()
}

# Compare dotted versions; returns -1 / 0 / 1.
# A trailing "-lab" suffix is treated as its base version (same as engine/software splitVersion).
# Other pre-release suffixes keep semver-like ordering (no pre-release is newer than one with one).
function Compare-SWGAgentVersion {
    param([string]$A, [string]$B)
    $parse = {
        param($v)
        if ([string]::IsNullOrWhiteSpace($v)) { throw "empty version" }
        $core = $v
        $pre = ''
        $dash = $v.IndexOf('-')
        if ($dash -ge 0) {
            $core = $v.Substring(0, $dash)
            $pre = $v.Substring($dash + 1)
            if ($pre -ieq 'lab') { $pre = '' }
        }
        if ([string]::IsNullOrWhiteSpace($core)) { throw "empty version" }
        $parts = @()
        foreach ($p in ($core -split '\.')) {
            if ($p -eq '') { throw "empty version segment in $v" }
            $n = 0
            if (-not [int]::TryParse($p, [ref]$n) -or $n -lt 0) {
                throw "non-numeric version segment '$p' in $v"
            }
            $parts += $n
        }
        return [pscustomobject]@{ Parts = $parts; Pre = $pre }
    }
    $left = & $parse $A
    $right = & $parse $B
    $n = [Math]::Max($left.Parts.Count, $right.Parts.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $av = if ($i -lt $left.Parts.Count) { $left.Parts[$i] } else { 0 }
        $bv = if ($i -lt $right.Parts.Count) { $right.Parts[$i] } else { 0 }
        if ($av -lt $bv) { return -1 }
        if ($av -gt $bv) { return 1 }
    }
    if ($left.Pre -eq $right.Pre) { return 0 }
    if (-not $left.Pre) { return 1 }
    if (-not $right.Pre) { return -1 }
    return [string]::CompareOrdinal($left.Pre, $right.Pre)
}

# F-117: refuse installing an older package over a newer install using SWG-Agent.version.
# both present -> refuse when incoming < installed
# incoming missing + installed present -> refuse (pre-F-117 package over a versioned install)
# installed missing + incoming present -> allow (unversioned install predates F-117)
# both missing -> allow (legacy to legacy)
# unparseable version -> throw
function Assert-SWGAgentNotDowngrade {
    param(
        [Parameter(Mandatory = $true)][string]$IncomingDir,
        [Parameter(Mandatory = $true)][string]$InstalledDir
    )
    $incomingPath = Join-Path $IncomingDir 'SWG-Agent.version'
    $installedPath = Join-Path $InstalledDir 'SWG-Agent.version'
    $incomingPresent = Test-Path -LiteralPath $incomingPath
    $installedPresent = Test-Path -LiteralPath $installedPath

    if (-not $incomingPresent -and -not $installedPresent) { return }
    if (-not $incomingPresent -and $installedPresent) {
        throw "Refusing agent install without SWG-Agent.version over a versioned install at $InstalledDir (F-117)."
    }
    if ($incomingPresent -and -not $installedPresent) { return }

    $incoming = Get-SWGAgentPackageVersion -Dir $IncomingDir
    $installed = Get-SWGAgentPackageVersion -Dir $InstalledDir
    if ($null -eq $incoming -or $null -eq $installed) {
        throw "Cannot compare agent versions for downgrade refusal (incoming='$incoming' installed='$installed')."
    }
    try {
        $cmp = Compare-SWGAgentVersion -A $incoming -B $installed
    } catch {
        throw "Cannot compare agent versions for downgrade refusal (incoming='$incoming' installed='$installed'): $_"
    }
    if ($cmp -lt 0) {
        throw "Refusing agent downgrade from $installed to $incoming (F-117)."
    }
}

function Test-SWGAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SWGInteractiveUser {
    $proc = Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $proc) { return $null }
    $own = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction SilentlyContinue
    if (-not $own -or -not $own.User) { return $null }
    try {
        $acct = New-Object System.Security.Principal.NTAccount($own.Domain, $own.User)
        $sid = $acct.Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        return $null
    }
    return [pscustomobject]@{ Domain = $own.Domain; User = $own.User; Sid = $sid }
}

function Set-SWGProxyOnKey {
    param(
        [Parameter(Mandatory = $true)][string]$KeyPath,
        [Parameter(Mandatory = $true)][string]$Proxy,
        [string]$Override = $script:SWGProxyOverride
    )
    if (-not (Test-Path $KeyPath)) {
        New-Item -Path $KeyPath -Force | Out-Null
    }
    Set-ItemProperty -Path $KeyPath -Name ProxyEnable -Value 1 -Type DWord
    Set-ItemProperty -Path $KeyPath -Name ProxyServer -Value $Proxy -Type String
    Set-ItemProperty -Path $KeyPath -Name ProxyOverride -Value $Override -Type String
    Set-ItemProperty -Path $KeyPath -Name AutoDetect -Value 0 -Type DWord
}

# W6F-INSTALL-R5: the same refusals as the appliance's own check (sidecar agent_package._data_address):
# loopback, unspecified, link-local and multicast, IPv4 and IPv6. None of them is, seen from a PC,
# the appliance's data address.
function Test-SWGUsableDataAddress {
    param([Parameter(Mandatory = $true)][System.Net.IPAddress]$Address)
    if ([System.Net.IPAddress]::IsLoopback($Address)) { return $false }
    if ($Address.Equals([System.Net.IPAddress]::Any) -or $Address.Equals([System.Net.IPAddress]::IPv6Any)) { return $false }
    if ($Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $Address.GetAddressBytes()
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }  # link-local 169.254.0.0/16
        if ($b[0] -ge 224 -and $b[0] -le 239) { return $false }  # multicast 224.0.0.0/4
        return $true
    }
    if ($Address.IsIPv6LinkLocal -or $Address.IsIPv6Multicast) { return $false }  # fe80::/10, ff00::/8
    return $true
}

# W6F-INSTALL-R4: appliance.json in the package (copied into the install dir): the appliance's data
# address, its gateway port and its enrolment URL, written by the appliance download (sidecar
# agent_package.py). $null when the package has none (a generic package, the MSI). A file that is
# there but does not name a usable gateway stops the caller: never a guessed gateway.
function Get-SWGApplianceInfo {
    param([string]$Dir = $script:SWGInstallDir)
    $path = Join-Path $Dir $script:SWGApplianceFile
    if (-not (Test-Path -LiteralPath $path)) {
        return $null
    }
    $bad = "$path does not name this appliance's data gateway. Download the agent package again from the Admin UI."
    try {
        $j = Get-Content -Raw -LiteralPath $path -ErrorAction Stop | ConvertFrom-Json
    } catch {
        throw $bad
    }
    $ip = $null
    $port = 0
    $url = $null
    if (-not [System.Net.IPAddress]::TryParse([string]$j.data_address, [ref]$ip) -or
        -not [int]::TryParse([string]$j.data_gateway_port, [ref]$port) -or $port -lt 1 -or $port -gt 65535 -or
        -not [Uri]::TryCreate([string]$j.enroll_server_url, [UriKind]::Absolute, [ref]$url) -or $url.Scheme -ne 'http' -or
        $url.Host.Trim('[', ']') -ne $ip.ToString() -or -not (Test-SWGUsableDataAddress -Address $ip)) {
        throw $bad
    }
    return [pscustomobject]@{
        DataAddress     = $ip.ToString()
        GatewayPort     = [string]$port
        EnrollServerUrl = $url.GetLeftPart([UriPartial]::Authority)
    }
}

# One gateway as the install writes it: host:port (an IPv6 address in brackets); the host also goes
# in the bypass list.
function New-SWGGateway {
    param([string]$GatewayHost, [string]$GatewayPort, [string]$Source)
    $h = $GatewayHost
    if ($h.Contains(':') -and -not $h.StartsWith('[')) {
        $h = "[$h]"
    }
    return [pscustomobject]@{
        Host       = $GatewayHost
        Port       = $GatewayPort
        Proxy      = "${h}:${GatewayPort}"
        BypassHost = $h
        Source     = $Source
    }
}

# W6F-INSTALL-R4: the gateway the install sets as the Windows proxy, or $null: the lab override,
# else the gateway the package names, else none. Never a built-in address.
function Get-SWGGateway {
    param([string]$Dir = $script:SWGInstallDir)
    if ($script:SWGDefaultGateway) {
        return New-SWGGateway -GatewayHost $script:SWGDefaultGateway -GatewayPort $script:SWGDefaultGatewayPort -Source 'SWG_LAB_GATEWAY'
    }
    $info = Get-SWGApplianceInfo -Dir $Dir
    if (-not $info) {
        return $null
    }
    return New-SWGGateway -GatewayHost $info.DataAddress -GatewayPort $info.GatewayPort -Source $script:SWGApplianceFile
}

function Set-SWGProxyForUserAndMachine {
    param(
        [string]$GatewayHost,
        [string]$GatewayPort = $script:SWGDefaultGatewayPort
    )
    # W6F-INSTALL-R4: the gateway passed (Apply-SWG-Lab-Proxy.ps1, lab builds only), else the one
    # the package names or the lab override (Get-SWGGateway). None: nothing is written and $null is
    # returned; the agent sets proxy_mode=direct from desired state after enrolment.
    if ($GatewayHost) {
        $gateway = New-SWGGateway -GatewayHost $GatewayHost -GatewayPort $GatewayPort -Source 'parameter'
    } else {
        $gateway = Get-SWGGateway
    }
    if (-not $gateway) {
        return $null
    }
    $proxy = $gateway.Proxy
    $override = "$($script:SWGProxyOverride);$($gateway.BypassHost)"

    Set-SWGProxyOnKey -KeyPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxy $proxy -Override $override
    Set-SWGProxyOnKey -KeyPath 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxy $proxy -Override $override
    Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name AutoConfigURL -ErrorAction SilentlyContinue

    Set-SWGProxyOnKey -KeyPath 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxy $proxy -Override $override
    Set-SWGProxyOnKey -KeyPath 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxy $proxy -Override $override

    $interactive = Get-SWGInteractiveUser
    if ($interactive) {
        $userKey = "Registry::HKEY_USERS\$($interactive.Sid)\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        $polKey = "Registry::HKEY_USERS\$($interactive.Sid)\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
        Set-SWGProxyOnKey -KeyPath $userKey -Proxy $proxy -Override $override
        Set-SWGProxyOnKey -KeyPath $polKey -Proxy $proxy -Override $override
        Remove-ItemProperty -Path $userKey -Name AutoConfigURL -ErrorAction SilentlyContinue
    }

    netsh winhttp set proxy $proxy $override | Out-Null
    return $proxy
}

function Install-SWGWindowsService {
    param([Parameter(Mandatory = $true)][string]$BinPath)
    $name = $script:SWGServiceName
    $existing = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Status -eq 'Running') {
            & sc.exe stop $name | Out-Null
            Start-Sleep -Seconds 2
        }
        & sc.exe delete $name | Out-Null
        Start-Sleep -Seconds 1
    }
    $quoted = '"{0}"' -f $BinPath
    $create = & sc.exe create $name binPath= $quoted start= auto obj= LocalSystem DisplayName= $script:SWGServiceDisplay
    if ($LASTEXITCODE -ne 0) {
        throw "sc create $name failed: $create"
    }
    & sc.exe description $name 'Amastan Endpoint Agent reconcile and software install' | Out-Null
    Set-SWGServiceFailureActions -Name $name
    & sc.exe start $name | Out-Null
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running') {
        Start-Sleep -Seconds 2
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    }
    if (-not $svc -or $svc.Status -ne 'Running') {
        throw "Service $name is not Running"
    }
}

function Set-SWGServiceFailureActions {
    param([string]$Name = $script:SWGServiceName)
    # Crash/kill recovery only - a clean sc stop is not a failure.
    & sc.exe failure $Name reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null
}

function Stop-SWGAgentBeforeCopy {
    # B9: copying over a running agent fails (files in use) and leaves a half-copied install.
    # Stop the service through the service manager first: a clean stop is not a failure, so the
    # restart actions above do not fire (a force-killed service would be restarted in 5 s). Then
    # stop the tray and CLI. Copy nothing while any of them still runs.
    param([int]$TimeoutSeconds = 30)
    $name = $script:SWGServiceName
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($svc -and "$($svc.Status)" -ne 'Stopped') {
        & sc.exe stop $name | Out-Null
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $status = "$($svc.Status)"
        while ($true) {
            $now = Get-Service -Name $name -ErrorAction SilentlyContinue
            $status = if ($now) { "$($now.Status)" } else { 'Stopped' }
            if ($status -eq 'Stopped' -or (Get-Date) -ge $deadline) { break }
            Start-Sleep -Milliseconds 500
        }
        if ($status -ne 'Stopped') {
            throw "Service $name did not stop within $TimeoutSeconds s (status $status); nothing was copied. Stop it, then run the installer again."
        }
    }
    $ui = @('SWG-Agent', 'SWG-Agent-CLI', 'pilot-tray')
    $all = $ui + @('SWG-Agent-Service')
    Get-Process -Name $ui -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Process -Name $all -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
    }
    $left = @(Get-Process -Name $all -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0) {
        $names = ($left | ForEach-Object { '{0} (pid {1})' -f $_.ProcessName, $_.Id }) -join ', '
        throw "Still running: $names; nothing was copied. Close them, then run the installer again."
    }
}

function Register-SWGTrayLogonTask {
    param([Parameter(Mandatory = $true)][string]$AgentExe)
    $task = 'SWG Agent'
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    cmd /c "schtasks /Delete /TN `"SWG Agent`" /F >nul 2>&1"
    cmd /c "schtasks /Delete /TN `"SWG Agent Tray`" /F >nul 2>&1"
    cmd /c "schtasks /Delete /TN `"AI-SWG Pilot Tray`" /F >nul 2>&1"
    $action = New-ScheduledTaskAction -Execute $AgentExe -WorkingDirectory (Split-Path -Parent $AgentExe)
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    $trigger.Delay = 'PT20S'
    # Medium integrity - elevated Setup must not start the tray as Administrator.
    # Win11 hides elevated NotifyIcons from the user notification area.
    $principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Register-SWGTrayUserPersistence -AgentExe $AgentExe
}

function Register-SWGTrayUserPersistence {
    param([Parameter(Mandatory = $true)][string]$AgentExe)
    $wsh = New-Object -ComObject WScript.Shell
    $startupCommon = Join-Path ([Environment]::GetFolderPath('CommonStartup')) 'Amastan Agent.lnk'
    if (-not (Test-Path (Split-Path $startupCommon))) {
        New-Item -ItemType Directory -Force -Path (Split-Path $startupCommon) | Out-Null
    }
    $lnk = $wsh.CreateShortcut($startupCommon)
    $lnk.TargetPath = $AgentExe
    $lnk.Arguments = ''
    $lnk.WorkingDirectory = Split-Path -Parent $AgentExe
    $lnk.WindowStyle = 7
    $lnk.Description = 'Amastan Endpoint Agent tray'
    $lnk.Save()

    $seen = @()
    Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
        $own = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
        if (-not $own -or -not $own.User) { return }
        $uid = "$($own.Domain)\$($own.User)"
        if ($seen -contains $uid) { return }
        $seen += $uid
        try {
            $acct = New-Object System.Security.Principal.NTAccount($own.Domain, $own.User)
            $sid = $acct.Translate([System.Security.Principal.SecurityIdentifier]).Value
            $runKey = "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run"
            if (-not (Test-Path $runKey)) {
                New-Item -Path $runKey -Force | Out-Null
            }
            New-ItemProperty -Path $runKey -Name 'SWG-Agent' -Value "`"$AgentExe`"" -PropertyType String -Force | Out-Null
        } catch {}
        $task = "SWG Agent Tray $(($own.User) -replace '[^A-Za-z0-9]', '_')"
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
        try {
            $act = New-ScheduledTaskAction -Execute $AgentExe -WorkingDirectory (Split-Path -Parent $AgentExe)
            $tr = New-ScheduledTaskTrigger -AtLogOn -User $uid
            $tr.Delay = 'PT20S'
            $pr = New-ScheduledTaskPrincipal -UserId $uid -LogonType Interactive -RunLevel Limited
            $st = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
            Register-ScheduledTask -TaskName $task -Action $act -Trigger $tr -Principal $pr -Settings $st -Force | Out-Null
        } catch {}
    }
}

function Start-SWGTrayNow {
    param([Parameter(Mandatory = $true)][string]$AgentExe)
    Get-Process -Name SWG-Agent, pilot-tray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    New-Item -ItemType Directory -Force -Path (Get-SWGUserDir) | Out-Null
    Set-Content -Path (Join-Path (Get-SWGUserDir) 'open-ui') -Value 'open' -Encoding ascii

    Register-SWGTrayLogonTask -AgentExe $AgentExe
    # explorer.exe starts the exe as the desktop user (not the UAC admin token).
    # Win11 does not show NotifyIcons from elevated processes.
    Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList "`"$AgentExe`""
    Start-Sleep -Seconds 4
    $alive = Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue
    if (-not $alive) {
        Start-ScheduledTask -TaskName 'SWG Agent' -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3
        $alive = Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue
    }
    if (-not $alive) {
        $log = Join-Path (Get-SWGUserDir) 'tray.log'
        throw "Tray process did not stay running (unelevated). See $log. Double-click Start-SWG-Tray.bat without Run as administrator."
    }
    return $alive | Select-Object -First 1
}

# W7: Intune, GPO, an RMM tool, WinRM and the MSI (deferred custom action, Impersonate="no") run the
# installer as SYSTEM or in session 0, often with nobody logged on. Session 0 has no user desktop: a
# tray started from there (explorer.exe included) never reaches a user. Returns why the run is
# unattended, or $null for an interactive run (admin double-click, Setup wizard).
function Get-SWGUnattendedReason {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($id.User -and $id.User.Value -eq 'S-1-5-18') {
        return 'running as SYSTEM'
    }
    if ([System.Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
        return "running in session 0 as $($id.Name)"
    }
    return $null
}

# Users with a desktop now: one entry per session that runs explorer.exe (never session 0).
function Get-SWGDesktopSession {
    $seen = @{}
    Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
        $sessionId = [int]$_.SessionId
        if ($sessionId -eq 0 -or $seen.ContainsKey($sessionId)) { return }
        $own = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
        if (-not $own -or -not $own.User) { return }
        $seen[$sessionId] = $true
        [pscustomobject]@{ User = "$($own.Domain)\$($own.User)"; SessionId = $sessionId }
    }
}

# W7: the tray step of an unattended install (Get-SWGUnattendedReason). Never throws for the tray
# and never starts explorer.exe or the tray itself (it would run as SYSTEM / in session 0). Registers
# the tray logon task as Start-SWGTrayNow does, so the tray starts at the next logon. When a user is
# logged on, Task Scheduler starts that task now: it runs in the user's own session, unelevated
# (BUILTIN\Users, RunLevel Limited). No open-ui request: a silent install opens no window on a
# user's desktop. Prints and returns what was done (Started, Sessions, Message).
function Start-SWGTrayUnattended {
    param(
        [Parameter(Mandatory = $true)][string]$AgentExe,
        [int]$WaitSeconds = 10
    )
    $task = 'SWG Agent'
    Register-SWGTrayLogonTask -AgentExe $AgentExe | Out-Null
    Write-Host "Tray: logon task '$task' registered; the tray starts when a user logs on."
    $sessions = @(Get-SWGDesktopSession)
    if ($sessions.Count -eq 0) {
        $msg = "nobody is logged on; the tray starts at the next logon (task '$task')."
        Write-Host "Tray: $msg" -ForegroundColor Yellow
        return [pscustomobject]@{ Started = $false; Sessions = @(); Message = $msg }
    }
    $who = ($sessions | ForEach-Object { '{0} (session {1})' -f $_.User, $_.SessionId }) -join ', '
    try {
        Start-ScheduledTask -TaskName $task -ErrorAction Stop | Out-Null
    } catch {
        Write-Warning "Tray: could not start task '$task' now: $_"
    }
    $ids = @($sessions | ForEach-Object { [int]$_.SessionId })
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    while ($true) {
        $running = @(Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue | Where-Object { $ids -contains [int]$_.SessionId })
        if ($running.Count -gt 0 -or (Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds 1
    }
    if ($running.Count -gt 0) {
        $runIn = (@($running | ForEach-Object { [int]$_.SessionId }) | Sort-Object -Unique) -join ', '
        $msg = "started in session $runIn through task '$task' (logged on: $who)."
        Write-Host "Tray: $msg" -ForegroundColor Green
        return [pscustomobject]@{ Started = $true; Sessions = $sessions; Message = $msg }
    }
    $msg = "not running for $who after $WaitSeconds s; it starts at the next logon (task '$task'), or now from Start > Amastan Agent."
    Write-Warning "Tray: $msg"
    return [pscustomobject]@{ Started = $false; Sessions = $sessions; Message = $msg }
}

function New-SWGAgentShortcuts {
    param([Parameter(Mandatory = $true)][string]$AgentExe)
    $wsh = New-Object -ComObject WScript.Shell
    $targets = @(
        (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Amastan Agent.lnk'),
        (Join-Path ([Environment]::GetFolderPath('CommonStartMenu')) 'Programs\Amastan Agent.lnk')
    )
    foreach ($path in $targets) {
        $dir = Split-Path -Parent $path
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
        }
        $lnk = $wsh.CreateShortcut($path)
        $lnk.TargetPath = $AgentExe
        $lnk.Arguments = 'open'
        $lnk.WorkingDirectory = Split-Path -Parent $AgentExe
        $lnk.WindowStyle = 7
        $lnk.Description = 'Amastan Endpoint Agent - troubleshooting and software'
        $lnk.Save()
    }
}

function Remove-SWGAgentShortcuts {
    $paths = @(
        (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Amastan Agent.lnk'),
        (Join-Path ([Environment]::GetFolderPath('CommonStartMenu')) 'Programs\Amastan Agent.lnk'),
        (Join-Path ([Environment]::GetFolderPath('CommonStartup')) 'Amastan Agent.lnk')
    )
    foreach ($path in $paths) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'SWG Agent Tray*' } | ForEach-Object {
        Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Test-SWGProxyWritten {
    $gateway = Get-SWGGateway
    if (-not $gateway) {
        return $false
    }
    $want = $gateway.Proxy
    $inet = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($inet -and [int]$inet.ProxyEnable -eq 1 -and [string]$inet.ProxyServer -eq $want) {
        return $true
    }
    $interactive = Get-SWGInteractiveUser
    if ($interactive) {
        $userInet = Get-ItemProperty -Path "Registry::HKEY_USERS\$($interactive.Sid)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        if ($userInet -and [int]$userInet.ProxyEnable -eq 1 -and [string]$userInet.ProxyServer -eq $want) {
            return $true
        }
    }
    return $false
}

function Test-SWGAgentReady {
    param(
        [switch]$RequireEnroll,
        # W7: an unattended install (Get-SWGUnattendedReason) does not start the tray itself; it
        # starts at the next logon. Only the tray check becomes optional: files, service, pipe and
        # proxy (when the install set one) stay required. Default: the tray is required, as before.
        [switch]$TrayOptional
    )
    $dir = $script:SWGInstallDir
    $errors = New-Object System.Collections.Generic.List[string]
    foreach ($f in @('SWG-Agent.exe', 'SWG-Agent-Service.exe', 'SWG-Agent-CLI.exe', 'ca.crt')) {
        if (-not (Test-Path (Join-Path $dir $f))) {
            $errors.Add("Missing $f") | Out-Null
        }
    }
    $svc = Get-Service -Name $script:SWGServiceName -ErrorAction SilentlyContinue
    if (-not $svc) {
        $errors.Add('Service SWGAgent is not installed') | Out-Null
    } elseif ($svc.Status -ne 'Running') {
        $errors.Add("Service SWGAgent is $($svc.Status)") | Out-Null
    }
    $trayRunning = [bool](Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue)
    if (-not $trayRunning -and -not $TrayOptional) {
        $errors.Add('Tray process SWG-Agent.exe is not running') | Out-Null
    }
    $pipe = '\\.\pipe\swg-agent'
    if ($svc -and $svc.Status -eq 'Running' -and -not (Test-Path $pipe)) {
        Start-Sleep -Seconds 2
        if (-not (Test-Path $pipe)) {
            $errors.Add('Named pipe \\.\pipe\swg-agent is missing') | Out-Null
        }
    }
    # W6F-INSTALL-R4: the proxy is required only when the install set one (the package's gateway or
    # a lab override); otherwise the agent sets it from desired state after enrolment.
    $gateway = Get-SWGGateway
    if ($gateway -and -not (Test-SWGProxyWritten)) {
        $errors.Add("Win11 proxy is not $($gateway.Proxy)") | Out-Null
    }
    if ($RequireEnroll) {
        $cli = Join-Path $dir 'SWG-Agent-CLI.exe'
        $env:PILOT_STATE_DIR = $script:SWGStateDir
        $status = & $cli status 2>&1 | Out-String
        if ($status -match 'not enrolled|No identity|missing identity|ERROR:') {
            $errors.Add('Agent is not enrolled') | Out-Null
        }
    }
    return [pscustomobject]@{
        Ok           = ($errors.Count -eq 0)
        Errors       = @($errors)
        TrayRunning  = $trayRunning
        TrayOptional = [bool]$TrayOptional
        ProxyApplied = [bool]$gateway
    }
}

function Write-SWGAgentReady {
    param($Result)
    if ($Result.Ok) {
        # W6F-INSTALL-R4: the proxy is named only when the install set one.
        $proxyNote = ' No proxy was set at install (this package names no appliance gateway): the agent sets it from the appliance after enrolment.'
        if ($Result.ProxyApplied) {
            $proxyNote = ''
        }
        if ($Result.TrayOptional -and -not $Result.TrayRunning) {
            Write-Host "SWG Agent ready: service$(if ($Result.ProxyApplied) { ', proxy,' }) and pipe are up. The tray is not running yet: it starts at the next logon.$proxyNote" -ForegroundColor Green
            return
        }
        if (-not $Result.ProxyApplied) {
            Write-Host "SWG Agent ready: service, tray, and pipe are up.$proxyNote" -ForegroundColor Green
            return
        }
        Write-Host 'SWG Agent ready: service, tray, proxy, and pipe are up.' -ForegroundColor Green
        return
    }
    Write-Host 'SWG Agent is not ready:' -ForegroundColor Red
    foreach ($e in $Result.Errors) {
        Write-Host "  - $e" -ForegroundColor Red
    }
}
