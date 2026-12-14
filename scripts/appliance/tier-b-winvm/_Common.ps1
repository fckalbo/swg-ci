# Shared helpers for Tier B manual WinVM scripts (SWG lab QA).
$ErrorActionPreference = 'Stop'

$Script:SwgProxyHost = if ($env:SWG_PROXY_HOST) { $env:SWG_PROXY_HOST } else { '192.168.122.79' }
$Script:SwgProxyPort = if ($env:SWG_PROXY_PORT) { $env:SWG_PROXY_PORT } else { '80' }
$Script:SwgProxy = "$SwgProxyHost`:$SwgProxyPort"
$Script:SwgLogDir = if ($env:SWG_TIERB_LOG_DIR) { $env:SWG_TIERB_LOG_DIR } else { $PSScriptRoot }
$Script:SwgResultFile = Join-Path $SwgLogDir 'tier-b-results.tsv'

function Write-TierBLog {
    param([string]$Message)
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Message"
    Write-Host $line
    Add-Content -Path (Join-Path $SwgLogDir 'tier-b-run.log') -Value $line -Encoding UTF8
}

function Write-TierBResult {
    param(
        [string]$SwgId,
        [ValidateSet('PASS', 'FAIL', 'WARN', 'SKIP', 'MANUAL')]
        [string]$Status,
        [string]$Detail
    )
    $row = "$Status`t$SwgId`t$Detail"
    Write-Host $row
    Add-Content -Path $Script:SwgResultFile -Value $row -Encoding UTF8
}

function Test-SwgProxyConfigured {
    $p = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if (-not $p -or $p.ProxyEnable -ne 1) {
        Write-TierBResult 'SWG-ID-01' 'FAIL' 'System proxy not enabled (ProxyEnable!=1)'
        return $false
    }
    if ($p.ProxyServer -notlike "*$SwgProxyHost*") {
        Write-TierBResult 'SWG-ID-01' 'WARN' "ProxyServer=$($p.ProxyServer) expected $SwgProxy"
    }
    return $true
}

function Invoke-SwgCurlProxy {
    param(
        [string]$Url,
        [string]$Method = 'GET',
        [string]$BodyFile = '',
        [string]$ContentType = ''
    )
    $args = @('-sS', '-o', 'tier-b-curl-body.txt', '-w', 'HTTP=%{http_code}', '-x', $SwgProxy, '--max-time', '45')
    if ($Method -eq 'POST') {
        $args += '-H', "Host: swg-tierb-$(Get-Random).tap.test"
    }
    if ($Method -eq 'POST') { $args += '-X', 'POST' }
    if ($ContentType) { $args += '-H', "Content-Type: $ContentType" }
    if ($BodyFile -and (Test-Path $BodyFile)) { $args += '-d', "@$BodyFile" }
    $args += $Url
    $raw = & curl.exe @args 2>&1 | Out-String
    $code = 0
    if ($raw -match 'HTTP=(\d{3})') { $code = [int]$Matches[1] }
    $body = ''
    if (Test-Path 'tier-b-curl-body.txt') { $body = Get-Content 'tier-b-curl-body.txt' -Raw -ErrorAction SilentlyContinue }
    $blocked = $false
    $markers = @('access blocked', 'blocked by ai', 'blocked by policy', 'request a review', 'submit appeal')
    $lower = ($body + ' ' + $raw).ToLower()
    foreach ($m in $markers) { if ($lower.Contains($m)) { $blocked = $true; break } }
    return [PSCustomObject]@{ Code = $code; Blocked = $blocked; Body = $body; Raw = $raw.Trim() }
}
