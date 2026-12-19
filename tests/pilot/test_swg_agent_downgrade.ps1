# F-117 installer downgrade gates (package version file). Plain asserts; no Pester.
# Run: pwsh -NoProfile -File tests/pilot/test_swg_agent_downgrade.ps1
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
function Assert-Throws {
    param([scriptblock]$Block, [string]$Msg, [string]$Match = '')
    $threw = $false
    $err = $null
    try { & $Block } catch { $threw = $true; $err = $_ }
    if (-not $threw) {
        Write-Host "FAIL: expected throw: $Msg" -ForegroundColor Red
        $script:failures++
        return
    }
    if ($Match -and ("$err" -notmatch $Match)) {
        Write-Host "FAIL: throw message mismatch for $Msg (got: $err)" -ForegroundColor Red
        $script:failures++
        return
    }
    Write-Host "ok: throws — $Msg"
}

$base = Join-Path ([System.IO.Path]::GetTempPath()) ("swg-agent-ver-" + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Force -Path $base | Out-Null
try {
    function New-VerDir {
        param(
            [string]$Name,
            # Untyped so an omitted Version stays absent (a [string]$null default becomes '').
            $Version = $null
        )
        $d = Join-Path $base $Name
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        if ($PSBoundParameters.ContainsKey('Version')) {
            # one line with trailing newline like the packager
            Set-Content -LiteralPath (Join-Path $d 'SWG-Agent.version') -Value "$Version" -Encoding ascii
        }
        return $d
    }

    # --- Compare-SWGAgentVersion / -lab as base ---
    Assert-True ((Compare-SWGAgentVersion -A '1.2.0' -B '1.2.0') -eq 0) 'equal versions'
    Assert-True ((Compare-SWGAgentVersion -A '1.1.9' -B '1.2.0') -lt 0) '1.1.9 < 1.2.0'
    Assert-True ((Compare-SWGAgentVersion -A '1.3.0' -B '1.2.0') -gt 0) '1.3.0 > 1.2.0'
    Assert-True ((Compare-SWGAgentVersion -A '1.2.0-lab' -B '1.2.0') -eq 0) '1.2.0-lab == 1.2.0 (lab is base)'
    Assert-True ((Compare-SWGAgentVersion -A '1.2.0-lab' -B '1.2.0-lab') -eq 0) 'lab == lab'
    Assert-True ((Compare-SWGAgentVersion -A '1.1.0-lab' -B '1.2.0') -lt 0) '1.1.0-lab < 1.2.0'
    Assert-Throws { Compare-SWGAgentVersion -A '1.x.0' -B '1.2.0' } 'unparseable compare throws' 'non-numeric|empty'

    # --- Assert rules ---
    # both missing -> allow
    $inMiss = New-VerDir 'in-miss'
    $instMiss = New-VerDir 'inst-miss'
    Assert-SWGAgentNotDowngrade -IncomingDir $inMiss -InstalledDir $instMiss
    Assert-True $true 'both missing -> allow'

    # installed missing + incoming present -> allow (unversioned install predates F-117)
    $inNew = New-VerDir 'in-new' '1.1.0'
    Assert-SWGAgentNotDowngrade -IncomingDir $inNew -InstalledDir $instMiss
    Assert-True $true 'installed missing + incoming present -> allow'

    # incoming missing + installed present -> refuse
    $instVer = New-VerDir 'inst-ver' '1.1.0'
    Assert-Throws {
        Assert-SWGAgentNotDowngrade -IncomingDir $inMiss -InstalledDir $instVer
    } 'incoming missing + installed present -> refuse' 'F-117|without SWG-Agent.version'

    # both present, incoming < installed -> refuse
    $inOld = New-VerDir 'in-old' '1.0.9'
    Assert-Throws {
        Assert-SWGAgentNotDowngrade -IncomingDir $inOld -InstalledDir $instVer
    } 'incoming older -> refuse' 'downgrade'

    # both present, incoming == installed -> allow
    $inSame = New-VerDir 'in-same' '1.1.0'
    Assert-SWGAgentNotDowngrade -IncomingDir $inSame -InstalledDir $instVer
    Assert-True $true 'same version -> allow'

    # both present, incoming > installed -> allow
    $inUp = New-VerDir 'in-up' '1.2.0'
    Assert-SWGAgentNotDowngrade -IncomingDir $inUp -InstalledDir $instVer
    Assert-True $true 'newer incoming -> allow'

    # lab vs base same -> allow
    $inLab = New-VerDir 'in-lab' '1.1.0-lab'
    Assert-SWGAgentNotDowngrade -IncomingDir $inLab -InstalledDir $instVer
    Assert-True $true '1.1.0-lab over 1.1.0 -> allow'

    # unparseable version -> throw
    $inBad = New-VerDir 'in-bad' 'not-a-version'
    Assert-Throws {
        Assert-SWGAgentNotDowngrade -IncomingDir $inBad -InstalledDir $instVer
    } 'unparseable incoming -> refuse' 'Cannot compare|non-numeric|empty'

    $instBad = New-VerDir 'inst-bad' '1.2.x'
    $inOk = New-VerDir 'in-ok2' '1.2.0'
    Assert-Throws {
        Assert-SWGAgentNotDowngrade -IncomingDir $inOk -InstalledDir $instBad
    } 'unparseable installed -> refuse' 'Cannot compare|non-numeric|empty'

    # empty version file content -> unparseable / refuse
    $inEmpty = New-VerDir 'in-empty'
    Set-Content -LiteralPath (Join-Path $inEmpty 'SWG-Agent.version') -Value '' -Encoding ascii
    Assert-Throws {
        Assert-SWGAgentNotDowngrade -IncomingDir $inEmpty -InstalledDir $instVer
    } 'empty version file -> refuse' 'Cannot compare|empty'
}
finally {
    Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -gt 0) {
    Write-Host "test_swg_agent_downgrade: $failures failure(s)" -ForegroundColor Red
    exit 1
}
Write-Host 'test_swg_agent_downgrade: OK'
exit 0
