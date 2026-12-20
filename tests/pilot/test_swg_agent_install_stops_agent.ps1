# B9: Install-SWG-Agent.ps1 over a running agent failed at Copy-Item (files in use) and left a
# half-copied install. The installer must stop the service (through the service manager, so the
# restart-on-failure actions do not fire), then the tray and CLI, and copy nothing while any of
# them still runs. Plain asserts; no Pester. Stand-ins replace Get-Service, sc.exe, Get-Process,
# Stop-Process and Start-Sleep, so this runs without Windows.
# Run: pwsh -NoProfile -File tests/pilot/test_swg_agent_install_stops_agent.ps1
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $repoRoot 'scripts/pilot/SWG-Agent-Common.ps1')

$failures = 0
function Assert-True {
    param([bool]$Cond, [string]$Msg)
    if (-not $Cond) {
        Write-Host "FAIL: $Msg" -ForegroundColor Red
        $script:failures++
    } else {
        Write-Host "ok: $Msg"
    }
}

# --- stand-ins -------------------------------------------------------------------------------
$script:svcStatus = $null      # $null = no service installed
$script:svcStuck = $false      # service ignores the stop request
$script:procs = @()            # running process names
$script:sticky = @()           # process names that survive Stop-Process
$script:calls = @()

function Get-Service {
    param([string]$Name, $ErrorAction)
    if ($null -eq $script:svcStatus) { return $null }
    [pscustomobject]@{ Name = $Name; Status = $script:svcStatus }
}
function sc.exe {
    $script:calls += ('sc ' + ($args -join ' '))
    if ($args[0] -eq 'stop' -and -not $script:svcStuck) {
        $script:svcStatus = 'Stopped'
        $script:procs = @($script:procs | Where-Object { $_ -ne 'SWG-Agent-Service' })
    }
}
function Get-Process {
    param([string[]]$Name, $ErrorAction)
    @($script:procs | Where-Object { $Name -contains $_ } | ForEach-Object { [pscustomobject]@{ ProcessName = $_; Id = 4242 } })
}
function Stop-Process {
    # An advanced function: -ErrorAction is a common parameter here, not declared.
    param([Parameter(ValueFromPipeline = $true)]$InputObject, [switch]$Force)
    process {
        $n = $InputObject.ProcessName
        $script:calls += "kill $n"
        if ($script:sticky -notcontains $n) {
            $script:procs = @($script:procs | Where-Object { $_ -ne $n })
        }
    }
}
function Start-Sleep { param($Seconds, $Milliseconds) }

function Reset-Box {
    param($Status, [string[]]$Procs, [switch]$Stuck, [string[]]$Sticky = @())
    $script:svcStatus = $Status
    $script:svcStuck = [bool]$Stuck
    $script:procs = @($Procs)
    $script:sticky = @($Sticky)
    $script:calls = @()
}

# --- 1. running agent: service stopped first, then tray and CLI; service exe never killed ------
Reset-Box -Status 'Running' -Procs @('SWG-Agent-Service', 'SWG-Agent', 'SWG-Agent-CLI', 'pilot-tray')
$threw = $null
try { Stop-SWGAgentBeforeCopy -TimeoutSeconds 1 } catch { $threw = $_ }
Assert-True ($null -eq $threw) "running agent: stops without error ($threw)"
Assert-True ($script:calls.Count -gt 0 -and $script:calls[0] -eq 'sc stop SWGAgent') 'running agent: first action is sc stop SWGAgent'
Assert-True (-not ($script:calls -contains 'kill SWG-Agent-Service')) 'running agent: the service process is never force-killed'
Assert-True ($script:calls -contains 'kill SWG-Agent') 'running agent: tray stopped'
Assert-True ($script:calls -contains 'kill SWG-Agent-CLI') 'running agent: CLI stopped'
Assert-True ($script:procs.Count -eq 0) 'running agent: nothing left running'

# --- 2. fresh PC: nothing to stop, nothing done ------------------------------------------------
Reset-Box -Status $null -Procs @()
$threw = $null
try { Stop-SWGAgentBeforeCopy -TimeoutSeconds 1 } catch { $threw = $_ }
Assert-True ($null -eq $threw) 'fresh PC: no error'
Assert-True ($script:calls.Count -eq 0) 'fresh PC: no stop calls'

# --- 3. service already stopped, tray still open (a user session) -------------------------------
Reset-Box -Status 'Stopped' -Procs @('SWG-Agent')
$threw = $null
try { Stop-SWGAgentBeforeCopy -TimeoutSeconds 1 } catch { $threw = $_ }
Assert-True ($null -eq $threw) 'stopped service + open tray: no error'
Assert-True (-not ($script:calls -match '^sc ')) 'stopped service: no sc call'
Assert-True ($script:procs.Count -eq 0) 'stopped service + open tray: tray stopped'

# --- 4. service will not stop: refuse before copying, say so ------------------------------------
Reset-Box -Status 'Running' -Procs @('SWG-Agent-Service', 'SWG-Agent') -Stuck
$threw = $null
try { Stop-SWGAgentBeforeCopy -TimeoutSeconds 1 } catch { $threw = $_ }
Assert-True ($null -ne $threw) 'stuck service: refuses'
Assert-True ("$threw" -match 'did not stop' -and "$threw" -match 'nothing was copied') "stuck service: message says it did not stop and nothing was copied ($threw)"
Assert-True (-not ($script:calls -contains 'kill SWG-Agent-Service')) 'stuck service: the service process is never force-killed'

# --- 5. a process survives: refuse before copying, name it --------------------------------------
Reset-Box -Status 'Running' -Procs @('SWG-Agent-Service', 'SWG-Agent') -Sticky @('SWG-Agent')
$threw = $null
try { Stop-SWGAgentBeforeCopy -TimeoutSeconds 1 } catch { $threw = $_ }
Assert-True ($null -ne $threw) 'surviving tray: refuses'
Assert-True ("$threw" -match 'SWG-Agent' -and "$threw" -match 'nothing was copied') "surviving tray: message names it ($threw)"

# --- 6. the installer stops the agent after the downgrade check and before the first copy -------
$installer = Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'scripts/pilot/Install-SWG-Agent.ps1')
$lines = $installer -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') }
$iGuard = [array]::FindIndex([string[]]$lines, [Predicate[string]] { param($l) $l -like 'Assert-SWGAgentNotDowngrade*' })
$iStop = [array]::FindIndex([string[]]$lines, [Predicate[string]] { param($l) $l -like 'Stop-SWGAgentBeforeCopy*' })
$iCopy = [array]::FindIndex([string[]]$lines, [Predicate[string]] { param($l) $l -match '\bCopy-Item\b' })
Assert-True ($iStop -ge 0) 'installer calls Stop-SWGAgentBeforeCopy'
Assert-True ($iGuard -ge 0 -and $iGuard -lt $iStop) 'installer: downgrade check comes first (a refused package stops nothing)'
Assert-True ($iCopy -gt $iStop) 'installer: agent stopped before the first Copy-Item'

if ($failures -gt 0) {
    Write-Host "$failures failure(s)" -ForegroundColor Red
    exit 1
}
Write-Host 'all install-stops-agent checks passed'
exit 0
