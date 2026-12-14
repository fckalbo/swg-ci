# Fix Firefox online (stub) installer on SWG lab VMs.
# Root causes: missing VC++ runtime (InetBgDL.dll), WinHTTP/HKLM proxy for elevated stub, Envoy reachability.
$ErrorActionPreference = 'Continue'
$GatewayHost = if ($env:SWG_LAB_GATEWAY) { $env:SWG_LAB_GATEWAY } else { '192.168.122.79' }
$GatewayPort = if ($env:SWG_LAB_GATEWAY_PORT) { $env:SWG_LAB_GATEWAY_PORT } else { 80 }
$proxyUrl = "http://${GatewayHost}:${GatewayPort}"
$log = Join-Path $env:USERPROFILE 'Desktop\Fix-Firefox-Online-Install.log'

function Log($m) { $line = "$(Get-Date -Format 'HH:mm:ss') $m"; Add-Content $log $line; Write-Host $line }

Remove-Item $log -Force -ErrorAction SilentlyContinue
Log '=== Fix Firefox online stub install ==='

# 1) Proxy (WinINET user + HKLM + WinHTTP)
$proxyScript = 'C:\Program Files\AI-SWG\Apply-SWG-Lab-Proxy.ps1'
if (Test-Path $proxyScript) { & $proxyScript -GatewayHost $GatewayHost -GatewayPort $GatewayPort | Out-Null }
$reachable = (Test-NetConnection $GatewayHost -Port $GatewayPort -WarningAction SilentlyContinue).TcpTestSucceeded
Log ("Envoy ${GatewayHost}:${GatewayPort} reachable: $reachable")
if (-not $reachable) { Log 'ERROR: SWG proxy is down. On appliance: docker restart swg-project-eval-envoy-1' }

# 2) VC++ 2015-2022 (InetBgDL dependency — Mozilla bug 1896868)
$needVc = -not (Test-Path 'C:\Windows\System32\vcruntime140.dll')
if ($needVc) {
  Log 'Installing VC++ 2015-2022 x64 redist (required by Firefox stub downloader)...'
  $vc = Join-Path $env:TEMP 'vc_redist.x64.exe'
  & curl.exe -sS -L -o $vc -x $proxyUrl --max-time 300 'https://aka.ms/vs/17/release/vc_redist.x64.exe'
  if ((Get-Item $vc -ErrorAction SilentlyContinue).Length -gt 1MB) {
    $p = Start-Process $vc -ArgumentList '/install','/quiet','/norestart' -Wait -PassThru
    Log ("VC++ x64 install exit=$($p.ExitCode)")
  } else { Log 'ERROR: could not download VC++ redist online' }
} else { Log 'VC++ x64 runtime already present' }

# 3) Copy runtime next to stub (Mozilla InetBgDL workaround)
$stub = Get-ChildItem (Join-Path $env:USERPROFILE 'Downloads') -Filter '*Firefox*Stub*.exe' -ErrorAction SilentlyContinue |
  Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $stub) {
  Log 'Downloading fresh Firefox stub online...'
  $stubPath = Join-Path $env:USERPROFILE 'Downloads\Firefox Setup Stub 141.0.exe'
  & curl.exe -sS -L -o $stubPath -x $proxyUrl 'https://download.mozilla.org/?product=firefox-stub&os=win64&lang=en-US'
  $stub = Get-Item $stubPath
}
if ($stub) {
  $dir = $stub.DirectoryName
  foreach ($dll in @('vcruntime140.dll','vcruntime140_1.dll','msvcp140.dll')) {
    $src = Join-Path $env:SystemRoot "System32\$dll"
    if (Test-Path $src) { Copy-Item $src $dir -Force -ErrorAction SilentlyContinue }
  }
  Log ("Stub ready: $($stub.FullName) ($($stub.Length) bytes)")
  Log 'Double-click the stub in Downloads to install Firefox online.'
} else { Log 'ERROR: no Firefox stub in Downloads' }

# 4) Quick online download sanity check (same stack as stub CDN fetch)
try {
  $wc = New-Object System.Net.WebClient
  $wc.Proxy = [System.Net.WebRequest]::GetSystemWebProxy()
  $wc.Proxy.Credentials = [System.Net.CredentialCache]::DefaultCredentials
  $test = Join-Path $env:TEMP 'online-dl-test.bin'
  $wc.DownloadFile('https://www.7-zip.org/a/7z2409-x64.exe', $test)
  Log ("Online download test OK (7-Zip): $((Get-Item $test).Length) bytes")
} catch { Log ("Online download test FAIL: $($_.Exception.Message)") }

Log 'Done. Retry Firefox stub install from Downloads.'
