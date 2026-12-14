<#
.SYNOPSIS
  Open a browser to a speed-test page (fast.com-style), wait for the result,
  save a screenshot, append the speed to a CSV, then repeat on an interval.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\speedtest-browser-loop.ps1 `
    -Url "http://192.168.1.1/speed/" -IntervalMin 30 -WaitSec 60

.EXAMPLE
  # One capture, then exit (dry run)
  powershell -ExecutionPolicy Bypass -File .\speedtest-browser-loop.ps1 -Url "http://10.0.0.5/" -Once

.NOTES
  CSV columns: Timestamp, SpeedMbps, Unit, DisplayedSpeed, Source, Screenshot, Url, Notes
  Speed comes from OCR of the screenshot when possible, otherwise from a download measurement.
#>

[CmdletBinding()]
param(
    [string]$Url          = "https://fast.com",
    [int]   $IntervalMin  = 30,
    [int]   $WaitSec      = 45,
    [string]$OutDir       = (Join-Path (Get-Location) "speedtest-screenshots"),
    [ValidateSet("firefox","edge","chrome","default")]
    [string]$Browser      = "firefox",
    # Optional download URL used when OCR cannot read a number from the screenshot.
    # Example for Cloudflare: https://speed.cloudflare.com/__down?bytes=25000000
    # Example for a local tester: http://192.168.1.1/speed/download?size=25000000
    [string]$MeasureUrl   = "",
    [switch]$KeepBrowser,
    [switch]$Once
)

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$Log = Join-Path $OutDir "speedtest-loop.log"
$Csv = Join-Path $OutDir "speedtest-results.csv"

if (-not $MeasureUrl) {
    if ($Url -match 'fast\.com') {
        $MeasureUrl = "https://speed.cloudflare.com/__down?bytes=25000000"
    }
}

function Write-Log {
    param([string]$Message)
    $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-ddTHH:mm:ss"), $Message
    Write-Host $line
    Add-Content -Path $Log -Value $line
}

function Ensure-CsvHeader {
    if (-not (Test-Path $Csv)) {
        "Timestamp,SpeedMbps,Unit,DisplayedSpeed,Source,Screenshot,Url,Notes" |
            Set-Content -Path $Csv -Encoding UTF8
    }
}

function Append-CsvRow {
    param(
        [string]$Timestamp,
        [string]$SpeedMbps,
        [string]$Unit,
        [string]$DisplayedSpeed,
        [string]$Source,
        [string]$Screenshot,
        [string]$TestUrl,
        [string]$Notes
    )
    Ensure-CsvHeader
    $escape = {
        param($v)
        $s = [string]$v
        if ($s -match '[,"\r\n]') { '"' + ($s -replace '"', '""') + '"' } else { $s }
    }
    $row = @(
        (& $escape $Timestamp),
        (& $escape $SpeedMbps),
        (& $escape $Unit),
        (& $escape $DisplayedSpeed),
        (& $escape $Source),
        (& $escape $Screenshot),
        (& $escape $TestUrl),
        (& $escape $Notes)
    ) -join ','
    Add-Content -Path $Csv -Value $row -Encoding UTF8
}

function Resolve-BrowserPath {
    param([string]$Which)

    $candidates = switch ($Which) {
        "firefox" { @(
            "$env:ProgramFiles\Mozilla Firefox\firefox.exe",
            "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe"
        ) }
        "edge" { @(
            "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
            "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
        ) }
        "chrome" { @(
            "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
            "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe"
        ) }
        default { @() }
    }

    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    return $null
}

function Open-Browser {
    param([string]$TargetUrl)

    if ($Browser -eq "default") {
        return (Start-Process $TargetUrl -PassThru)
    }

    $exe = Resolve-BrowserPath -Which $Browser
    if (-not $exe) {
        Write-Log "WARN: $Browser not found; falling back to default browser."
        return (Start-Process $TargetUrl -PassThru)
    }

    $args = @($TargetUrl)
    if ($Browser -eq "firefox") {
        $profile = Join-Path $OutDir ".ff-profile"
        if (-not (Test-Path $profile)) { New-Item -ItemType Directory -Path $profile -Force | Out-Null }
        $args = @("-profile", $profile, "-no-remote", "-new-instance", $TargetUrl)
    }
    elseif ($Browser -in @("edge","chrome")) {
        $args = @("--new-window", $TargetUrl)
    }

    return (Start-Process -FilePath $exe -ArgumentList $args -PassThru)
}

function Save-Screenshot {
    param([string]$Path)

    $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
    $gfx = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $gfx.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
        $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $gfx.Dispose()
        $bmp.Dispose()
    }
}

function Stop-BrowserProcess {
    param($Proc)
    if ($null -eq $Proc) { return }
    try {
        if (-not $Proc.HasExited) {
            Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
        }
    } catch { }
}

function Convert-ToMbps {
    param([double]$Value, [string]$Unit)
    switch -Regex ($Unit.ToLower()) {
        '^(gbps|gb/s|gbit)' { return [math]::Round($Value * 1000, 2) }
        '^(mbps|mb/s|mbit)' { return [math]::Round($Value, 2) }
        '^(kbps|kb/s|kbit)' { return [math]::Round($Value / 1000, 3) }
        default             { return [math]::Round($Value, 2) }
    }
}

function Get-SpeedFromOcrText {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }

    # Prefer patterns that include an explicit unit (fast.com / common local testers).
    $rx = [regex]'(?i)(\d+(?:[.,]\d+)?)\s*(Gbps|Gb/s|Gbit|Mbps|Mb/s|Mbit|Kbps|Kb/s|Kbit)'
    $matches = $rx.Matches($Text)
    if ($matches.Count -eq 0) { return $null }

    # Take the largest Mbps-equivalent reading (usually the main result, not upload/latency).
    $best = $null
    foreach ($m in $matches) {
        $raw = [double]($m.Groups[1].Value -replace ',', '.')
        $unit = $m.Groups[2].Value
        $mbps = Convert-ToMbps -Value $raw -Unit $unit
        $candidate = [pscustomobject]@{
            DisplayedSpeed = ("{0} {1}" -f $m.Groups[1].Value, $unit)
            SpeedMbps      = $mbps
            Unit           = "Mbps"
        }
        if ($null -eq $best -or $candidate.SpeedMbps -gt $best.SpeedMbps) {
            $best = $candidate
        }
    }
    return $best
}

function Get-OcrTextFromImage {
    param([string]$ImagePath)

    # Built-in Windows 10/11 OCR (WinRT). Soft-fail if unavailable.
    try {
        Add-Type -AssemblyName System.Runtime.WindowsRuntime -ErrorAction Stop | Out-Null

        $null = [Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
        $null = [Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics,ContentType=WindowsRuntime]
        $null = [Windows.Media.Ocr.OcrEngine,Windows.Foundation,ContentType=WindowsRuntime]

        $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() |
            Where-Object {
                $_.Name -eq 'AsTask' -and
                $_.IsGenericMethod -and
                $_.GetParameters().Count -eq 1
            } | Select-Object -First 1)

        function Await-WinRT {
            param($WinRtOp, [Type]$ResultType)
            $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
            $netTask = $asTask.Invoke($null, @($WinRtOp))
            $netTask.Wait(-1) | Out-Null
            return $netTask.Result
        }

        $file = Await-WinRT `
            ([Windows.Storage.StorageFile]::GetFileFromPathAsync((Resolve-Path $ImagePath).Path)) `
            ([Windows.Storage.StorageFile])

        $stream = Await-WinRT ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
        $decoder = Await-WinRT ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        $bitmap = Await-WinRT ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])

        $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
        if ($null -eq $engine) {
            $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage(
                (New-Object Windows.Globalization.Language "en"))
        }
        if ($null -eq $engine) { return $null }

        $result = Await-WinRT ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
        return $result.Text
    }
    catch {
        Write-Log ("OCR unavailable: {0}" -f $_.Exception.Message)
        return $null
    }
}

function Measure-DownloadSpeedMbps {
    param([string]$TestUrl, [int]$TimeoutSec = 90)

    if ([string]::IsNullOrWhiteSpace($TestUrl)) { return $null }

    try {
        Write-Log "Measuring download speed via $TestUrl"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        # Stream to a temp file so large payloads don't sit in memory.
        $tmp = Join-Path $env:TEMP ("speedtest-measure-{0}.bin" -f [guid]::NewGuid().ToString("N"))
        try {
            Invoke-WebRequest -Uri $TestUrl -OutFile $tmp -UseBasicParsing -TimeoutSec $TimeoutSec
            $sw.Stop()
            $bytes = (Get-Item $tmp).Length
        }
        finally {
            Remove-Item -Force -ErrorAction SilentlyContinue $tmp
        }

        if ($bytes -le 0 -or $sw.Elapsed.TotalSeconds -le 0) { return $null }
        $mbps = ($bytes * 8.0 / 1000000.0) / $sw.Elapsed.TotalSeconds
        return [math]::Round($mbps, 2)
    }
    catch {
        Write-Log ("Download measure failed: {0}" -f $_.Exception.Message)
        return $null
    }
}

function Invoke-Once {
    $stamp = Get-Date
    $ts    = $stamp.ToString("yyyyMMdd-HHmmss")
    $iso   = $stamp.ToString("yyyy-MM-ddTHH:mm:ss")
    $shot  = Join-Path $OutDir "speedtest-$ts.png"
    $shotName = Split-Path $shot -Leaf

    Write-Log "Opening $Url ($Browser)"
    $proc = Open-Browser -TargetUrl $Url

    Write-Log "Waiting ${WaitSec}s for speed test to finish..."
    Start-Sleep -Seconds $WaitSec

    Save-Screenshot -Path $shot
    Write-Log "Saved $shot"

    $speedMbps = $null
    $displayed = ""
    $source    = ""
    $notes     = ""
    $unit      = "Mbps"

    # 1) Prefer the number shown on screen (matches the screenshot).
    $ocrText = Get-OcrTextFromImage -ImagePath $shot
    if ($ocrText) {
        $parsed = Get-SpeedFromOcrText -Text $ocrText
        if ($parsed) {
            $speedMbps = $parsed.SpeedMbps
            $displayed = $parsed.DisplayedSpeed
            $source    = "ocr"
            Write-Log ("OCR speed: {0} ({1} Mbps)" -f $displayed, $speedMbps)
        }
        else {
            Write-Log "OCR ran but no speed-like number found."
        }
    }

    # 2) Fallback: timed download measurement.
    if ($null -eq $speedMbps) {
        $measured = Measure-DownloadSpeedMbps -TestUrl $MeasureUrl
        if ($null -ne $measured) {
            $speedMbps = $measured
            $displayed = ("{0} Mbps" -f $measured)
            $source    = "measured"
            $notes     = "OCR unavailable or no match; used MeasureUrl download"
            Write-Log ("Measured speed: {0} Mbps" -f $speedMbps)
        }
        else {
            $source = "none"
            $notes  = "Could not read OCR speed and no MeasureUrl measurement"
            Write-Log "WARN: no speed value recorded for this run"
        }
    }

    Append-CsvRow `
        -Timestamp $iso `
        -SpeedMbps $(if ($null -ne $speedMbps) { $speedMbps } else { "" }) `
        -Unit $unit `
        -DisplayedSpeed $displayed `
        -Source $source `
        -Screenshot $shotName `
        -TestUrl $Url `
        -Notes $notes

    Write-Log "CSV updated: $Csv"

    if (-not $KeepBrowser) {
        Stop-BrowserProcess -Proc $proc
        Start-Sleep -Seconds 1
    }
}

Ensure-CsvHeader

Write-Host "Speed-test loop"
Write-Host "  url:       $Url"
Write-Host "  browser:   $Browser"
Write-Host "  every:     $IntervalMin min"
Write-Host "  wait:      ${WaitSec}s after open"
Write-Host "  out:       $OutDir"
Write-Host "  csv:       $Csv"
Write-Host "  measure:   $(if ($MeasureUrl) { $MeasureUrl } else { '(none — set -MeasureUrl for fallback)' })"
Write-Host "  once:      $($Once.IsPresent)"
Write-Host "  keep:      $($KeepBrowser.IsPresent)"
Write-Host "Ctrl+C to stop."
Write-Host ""

while ($true) {
    try {
        Invoke-Once
    }
    catch {
        Write-Log ("Capture failed: {0}" -f $_.Exception.Message)
        try {
            Append-CsvRow `
                -Timestamp ((Get-Date).ToString("yyyy-MM-ddTHH:mm:ss")) `
                -SpeedMbps "" `
                -Unit "Mbps" `
                -DisplayedSpeed "" `
                -Source "error" `
                -Screenshot "" `
                -TestUrl $Url `
                -Notes $_.Exception.Message
        } catch { }
    }

    if ($Once) { break }

    Write-Log "Sleeping $IntervalMin minutes..."
    Start-Sleep -Seconds ($IntervalMin * 60)
}
