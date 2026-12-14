param(
  [Parameter(Mandatory = $true)][string]$Url,
  [string]$OutDir = 'C:\Windows\Temp\swg-block-page',
  [string]$InteractivePass = 'CHANGE_ME_LAB_PASSWORD'
)
$ErrorActionPreference = 'Continue'
function Line($k, $v) { Write-Output ("$k=" + $v) }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$hdrPath = Join-Path $OutDir 'win11-http.headers.txt'
$bodyPath = Join-Path $OutDir 'win11-http.body.html'
$deskPng = Join-Path $OutDir 'win11-desktop.png'
$interactivePs1 = Join-Path $OutDir 'interactive.ps1'

$cs = Get-CimInstance Win32_ComputerSystem
Line 'HOSTNAME' $cs.Name
Line 'LOGGED_ON' $(if ($cs.UserName) { $cs.UserName } else { 'none' })
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
Line 'PROXY_ENABLE' $inet.ProxyEnable
Line 'PROXY_SERVER' $inet.ProxyServer
Line 'PAC' $inet.AutoConfigURL
netsh winhttp show proxy | ForEach-Object { if ($_.Trim()) { Line 'WINHTTP' $_.Trim() } }

$edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
if (-not (Test-Path $edge)) { $edge = Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe' }
Line 'EDGE_PATH' $(if (Test-Path $edge) { $edge } else { 'missing' })

$consoleUser = $cs.UserName
if (-not $consoleUser) {
  $ex = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($ex) {
    $owner = Invoke-CimMethod -InputObject $ex -MethodName GetOwner -ErrorAction SilentlyContinue
    if ($owner -and $owner.User) { $consoleUser = $owner.Domain + '\' + $owner.User }
  }
}
Line 'CONSOLE_USER' $(if ($consoleUser) { $consoleUser } else { 'none' })

# Launch Edge on the console BEFORE any WinRM HTTP fetch so the first
# browser request can receive sidecar HTML instead of wasm L1 fallback.
$psEscUrl = $Url.Replace("'", "''")
$psEscEdge = $edge.Replace("'", "''")
$psEscPng = $deskPng.Replace("'", "''")
@(
  '$ErrorActionPreference = ''Continue'''
  "Start-Process -FilePath '$psEscEdge' -ArgumentList '--new-window','--start-maximized','--disable-features=Translate,TranslateUI','--lang=en-US','$psEscUrl'"
  'Start-Sleep -Seconds 10'
  'Add-Type -AssemblyName System.Windows.Forms,System.Drawing'
  '$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds'
  '$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height'
  '$g = [System.Drawing.Graphics]::FromImage($bmp)'
  '$g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)'
  "`$bmp.Save('$psEscPng', [System.Drawing.Imaging.ImageFormat]::Png)"
  '$g.Dispose(); $bmp.Dispose()'
  "if (Test-Path '$psEscPng') { 'INTERACTIVE_PNG_OK bytes=' + (Get-Item '$psEscPng').Length } else { 'INTERACTIVE_PNG_MISSING' }"
) | Set-Content -Path $interactivePs1 -Encoding ASCII

$taskName = 'SWG-QA-BlockPageShot'
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
$taskOk = 'no'
if ($consoleUser -and (Test-Path $edge)) {
  try {
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ("-NoProfile -ExecutionPolicy Bypass -File `"$interactivePs1`"")
    $principal = New-ScheduledTaskPrincipal -UserId $consoleUser -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
    try {
      Start-ScheduledTask -TaskName $taskName
      $taskOk = 'started-no-password'
    } catch {
      Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
      $action2 = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ("-NoProfile -ExecutionPolicy Bypass -File `"$interactivePs1`"")
      Register-ScheduledTask -TaskName $taskName -Action $action2 -User $consoleUser -Password $InteractivePass -Settings $settings -Force | Out-Null
      Start-ScheduledTask -TaskName $taskName
      $taskOk = 'started-with-password'
    }
    $deadline = (Get-Date).AddSeconds(25)
    do {
      Start-Sleep -Seconds 2
      $info = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction SilentlyContinue
      if ($info -and $info.LastTaskResult -eq 0 -and (Test-Path $deskPng)) { break }
    } while ((Get-Date) -lt $deadline)
  } catch {
    $taskOk = ('fail:' + ($_.Exception.Message -replace '\t|\n', ' '))
  }
}
Line 'TASK' $taskOk
Line 'DESKTOP_PNG' $(if (Test-Path $deskPng) { 'yes bytes=' + (Get-Item $deskPng).Length } else { 'missing' })

if (-not (Test-Path $deskPng) -and (Test-Path $edge)) {
  try {
    Start-Process -FilePath $edge -ArgumentList '--new-window','--start-maximized','--disable-features=Translate,TranslateUI','--lang=en-US',$Url | Out-Null
    Line 'EDGE_WINRM_LAUNCH' 'yes'
  } catch {
    Line 'EDGE_WINRM_LAUNCH' ('fail:' + $_.Exception.Message)
  }
} else {
  Line 'EDGE_WINRM_LAUNCH' 'skipped'
}

Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue

# HTTP fetch after the interactive shot so it cannot consume sidecar HTML first.
$proxy = New-Object System.Net.WebProxy('http://192.168.122.79:80', $true)
$code = '000'
$err = ''
$body = ''
try {
  $req = [Net.HttpWebRequest]::Create($Url)
  $req.Proxy = $proxy
  $req.Timeout = 20000
  $req.ReadWriteTimeout = 20000
  $req.AllowAutoRedirect = $false
  $req.UserAgent = 'SWG-Lab-BlockPage/1.0'
  $req.KeepAlive = $false
  $resp = $null
  try {
    $resp = $req.GetResponse()
  } catch [Net.WebException] {
    $err = $_.Exception.Message
    $resp = $_.Exception.Response
  }
  if ($resp) {
    $hr = [Net.HttpWebResponse]$resp
    $code = [int]$hr.StatusCode
    $sb = New-Object Text.StringBuilder
    foreach ($h in $hr.Headers.AllKeys) { [void]$sb.AppendLine(($h + ': ' + $hr.Headers[$h])) }
    [IO.File]::WriteAllText($hdrPath, $sb.ToString())
    $sr = New-Object IO.StreamReader($hr.GetResponseStream())
    $body = $sr.ReadToEnd()
    $sr.Close()
    $hr.Close()
    [IO.File]::WriteAllText($bodyPath, $body)
  }
} catch {
  $err = $_.Exception.Message
}
Line 'WIN11_HTTP_CODE' $code
Line 'WIN11_HTTP_ERR' ($err -replace '\t|\n', ' ')
Line 'WIN11_BODY_BYTES' $(if ($body) { $body.Length } else { 0 })
$title = ''
if ($body -match '<title>([^<]+)</title>') { $title = $Matches[1] }
$h1 = ''
if ($body -match '<h1>([^<]+)</h1>') { $h1 = $Matches[1] }
$badge = ''
if ($body -match 'class="badge">([^<]+)') { $badge = $Matches[1] }
Line 'WIN11_TITLE' $title
Line 'WIN11_H1' $h1
Line 'WIN11_BADGE' $badge
$snip = (($body -replace '\s+', ' ').Substring(0, [Math]::Min(180, ($body -replace '\s+', ' ').Length)))
Line 'WIN11_SNIP' $snip
Line 'BLOCK_PAGE_SHOT_DONE' 'yes'
