# Shared install/enroll/verify helpers. Dot-source from other SWG Agent scripts.
# Do not run this file directly.

$script:SWGInstallDir = 'C:\Program Files\AI-SWG'
$script:SWGStateDir = 'C:\ProgramData\AI-SWG\pilot'
$script:SWGServiceName = 'SWGAgent'
$script:SWGServiceDisplay = 'Amastan Endpoint Agent'
$script:SWGDefaultGateway = $(if ($env:SWG_LAB_GATEWAY) { $env:SWG_LAB_GATEWAY } else { '192.168.122.79' })
$script:SWGDefaultGatewayPort = $(if ($env:SWG_LAB_GATEWAY_PORT) { $env:SWG_LAB_GATEWAY_PORT } else { '80' })
$script:SWGProxyOverride = '<local>;localhost;127.*;192.168.122.*;*.corp.amastan.local'

function Get-SWGInstallDir { $script:SWGInstallDir }
function Get-SWGStateDir { $script:SWGStateDir }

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

function Set-SWGProxyForUserAndMachine {
    param(
        [string]$GatewayHost = $script:SWGDefaultGateway,
        [string]$GatewayPort = $script:SWGDefaultGatewayPort
    )
    $proxy = "${GatewayHost}:${GatewayPort}"
    $override = $script:SWGProxyOverride

    Set-SWGProxyOnKey -KeyPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxy $proxy
    Set-SWGProxyOnKey -KeyPath 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxy $proxy
    Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name AutoConfigURL -ErrorAction SilentlyContinue

    Set-SWGProxyOnKey -KeyPath 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxy $proxy
    Set-SWGProxyOnKey -KeyPath 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' -Proxy $proxy

    $interactive = Get-SWGInteractiveUser
    if ($interactive) {
        $userKey = "Registry::HKEY_USERS\$($interactive.Sid)\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        $polKey = "Registry::HKEY_USERS\$($interactive.Sid)\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"
        Set-SWGProxyOnKey -KeyPath $userKey -Proxy $proxy
        Set-SWGProxyOnKey -KeyPath $polKey -Proxy $proxy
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
    New-Item -ItemType Directory -Force -Path $script:SWGStateDir | Out-Null
    Set-Content -Path (Join-Path $script:SWGStateDir 'open-ui') -Value 'open' -Encoding ascii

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
        $log = Join-Path $script:SWGStateDir 'tray.log'
        throw "Tray process did not stay running (unelevated). See $log. Double-click Start-SWG-Tray.bat without Run as administrator."
    }
    return $alive | Select-Object -First 1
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
    $want = "${script:SWGDefaultGateway}:${script:SWGDefaultGatewayPort}"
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
    param([switch]$RequireEnroll)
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
    if (-not (Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue)) {
        $errors.Add('Tray process SWG-Agent.exe is not running') | Out-Null
    }
    $pipe = '\\.\pipe\swg-agent'
    if ($svc -and $svc.Status -eq 'Running' -and -not (Test-Path $pipe)) {
        Start-Sleep -Seconds 2
        if (-not (Test-Path $pipe)) {
            $errors.Add('Named pipe \\.\pipe\swg-agent is missing') | Out-Null
        }
    }
    if (-not (Test-SWGProxyWritten)) {
        $errors.Add("Win11 proxy is not ${script:SWGDefaultGateway}:${script:SWGDefaultGatewayPort}") | Out-Null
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
        Ok     = ($errors.Count -eq 0)
        Errors = @($errors)
    }
}

function Write-SWGAgentReady {
    param($Result)
    if ($Result.Ok) {
        Write-Host 'SWG Agent ready: service, tray, proxy, and pipe are up.' -ForegroundColor Green
        return
    }
    Write-Host 'SWG Agent is not ready:' -ForegroundColor Red
    foreach ($e in $Result.Errors) {
        Write-Host "  - $e" -ForegroundColor Red
    }
}
