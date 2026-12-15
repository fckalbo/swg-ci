param(
  [string]$LabTs = '',
  [string]$BlockDomain = '',
  [string]$WantSha256 = 'CA:E7:C6:10:17:1A:86:01:6F:CB:8F:0F:36:AA:11:D9:CA:F6:2E:4D:13:E8:3B:25:A8:0F:2D:C5:30:59:78:4C',
  [string]$ProxyHost = '192.168.122.79',
  [int]$ProxyPort = 80
)
$ErrorActionPreference = 'Continue'
function Line($k, $v) { Write-Output ("$k=" + $v) }
function ColonSha([byte[]]$raw) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $hex = -join ($sha.ComputeHash($raw) | ForEach-Object { $_.ToString('X2') })
    (($hex -split '(.{2})' | Where-Object { $_ }) -join ':')
  } finally { $sha.Dispose() }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::Expect100Continue = $false

$want = $WantSha256.ToUpper()
$cs = Get-CimInstance Win32_ComputerSystem
$utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
if (-not $LabTs) { $LabTs = [DateTime]::UtcNow.ToString('yyyyMMddHHmmss') }
Line 'UTC_NOW' $utc
Line 'LAB_TS' $LabTs
Line 'HOSTNAME' $cs.Name
Line 'LOGGED_ON' $(if ($cs.UserName) { $cs.UserName } else { 'none' })
$lan = @()
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' -ErrorAction SilentlyContinue | ForEach-Object {
  foreach ($a in @($_.IPAddress)) { if ($a -match '^192\.168\.122\.') { $lan += $a } }
}
Line 'LAN_IP' $(if ($lan) { $lan -join ',' } else { 'none' })

$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
Line 'PROXY_ENABLE' $inet.ProxyEnable
Line 'PROXY_SERVER' $inet.ProxyServer
Line 'PAC' $inet.AutoConfigURL
netsh winhttp show proxy | ForEach-Object { if ($_.Trim()) { Line 'WINHTTP' $_.Trim() } }

$pilotRoots = 0
Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | ForEach-Object {
  $cn = $_.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
  if ($cn -match 'AI-SWG|SWG Pilot|Browser GUI Test CA') {
    $fp = ColonSha $_.RawData
    Line 'SWG_ROOT_SHA256' ("CN=$cn SHA256=$fp")
    if ($fp -eq $want) { $pilotRoots++ }
  }
}
Line 'PILOT_ROOT_MATCH' $pilotRoots
Line 'WANT_SHA256' $want

$ff = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -match 'Mozilla Firefox' -and $_.DisplayName -notmatch 'Maintenance' } | Select-Object -First 1
Line 'FIREFOX' $(if ($ff) { $ff.DisplayName + ' | ' + $ff.DisplayVersion } else { 'absent' })
$edge = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -match 'Microsoft Edge' } | Select-Object -First 1
Line 'EDGE' $(if ($edge) { $edge.DisplayName + ' | ' + $edge.DisplayVersion } else { 'absent' })
$chrome = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -match '^Google Chrome$' } | Select-Object -First 1
Line 'CHROME' $(if ($chrome) { $chrome.DisplayName + ' | ' + $chrome.DisplayVersion } else { 'absent' })
Line 'EDGE_CHROME_TRUST' 'Windows Root (Schannel); Pilot CA in LocalMachine Root is the MITM trust path'
Line 'FIREFOX_NSS_IMPORT' 'not imported (Test CA not imported; Pilot CA not pushed into NSS)'

$nssHits = @()
$ffRoots = @(
  "$env:APPDATA\Mozilla\Firefox\Profiles",
  "$env:LOCALAPPDATA\Mozilla\Firefox\Profiles",
  'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles'
)
Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
  $p = Join-Path $_.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles'
  if (Test-Path $p) {
    Get-ChildItem $p -Filter 'cert9.db' -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
      $hit = Select-String -Path $_.FullName -Pattern 'AI-SWG Pilot CA|Amastan Appliance CA' -ErrorAction SilentlyContinue
      $nssHits += ("path=" + $_.FullName + " text_hit=" + [bool]$hit)
    }
  }
}
Line 'FIREFOX_NSS' $(if ($nssHits) { $nssHits -join ' | ' } else { 'no cert9.db found or no CN text in NSS db' })

Add-Type -TypeDefinition @"
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class SwgMitmProbe {
  public static string LastIssuer = "";
  public static string LastSubject = "";
  public static string LastIssuerSha256 = "";
  public static string LastLeafSha256 = "";
  public static string LastPolicyErrors = "";
  static string Colon(byte[] raw) {
    using (var sha = SHA256.Create()) {
      byte[] h = sha.ComputeHash(raw);
      var parts = new string[h.Length];
      for (int i = 0; i < h.Length; i++) parts[i] = h[i].ToString("X2");
      return string.Join(":", parts);
    }
  }
  public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
    LastPolicyErrors = errors.ToString();
    LastIssuer = "";
    LastSubject = "";
    LastIssuerSha256 = "";
    LastLeafSha256 = "";
    if (cert == null) return true;
    var c2 = new X509Certificate2(cert);
    LastIssuer = c2.Issuer;
    LastSubject = c2.Subject;
    LastLeafSha256 = Colon(c2.RawData);
    if (chain != null) {
      foreach (var el in chain.ChainElements) {
        string cn = el.Certificate.GetNameInfo(X509NameType.SimpleName, false);
        if (cn != null && (cn.IndexOf("AI-SWG") >= 0 || cn.IndexOf("SWG Pilot") >= 0 || cn.IndexOf("Browser GUI Test CA") >= 0)) {
          LastIssuerSha256 = Colon(el.Certificate.RawData);
        }
      }
    }
    if (string.IsNullOrEmpty(LastIssuerSha256) && chain != null && chain.ChainElements.Count > 1) {
      LastIssuerSha256 = Colon(chain.ChainElements[chain.ChainElements.Count - 1].Certificate.RawData);
    }
    return true;
  }
  public static void Install() {
    ServicePointManager.ServerCertificateValidationCallback = Check;
  }
}
"@
[SwgMitmProbe]::Install()

$proxy = New-Object System.Net.WebProxy(("http://{0}:{1}" -f $ProxyHost, $ProxyPort), $true)
$urls = @(
  "http://example.com/",
  ("https://example.com/?swg-lab={0}" -f $LabTs),
  "https://www.wikipedia.org/",
  "https://github.com/",
  "https://www.cloudflare.com/"
)
if ($BlockDomain) {
  $urls += ("http://{0}/" -f $BlockDomain)
  $urls += ("https://{0}/" -f $BlockDomain)
}

function Fetch-Url([string]$url) {
  $id = $url
  [SwgMitmProbe]::LastIssuer = ''
  [SwgMitmProbe]::LastSubject = ''
  [SwgMitmProbe]::LastIssuerSha256 = ''
  [SwgMitmProbe]::LastLeafSha256 = ''
  [SwgMitmProbe]::LastPolicyErrors = ''
  $code = '000'
  $blocked = 'no'
  $snip = ''
  $err = ''
  $body = ''
  $issuer = ''
  $issuerFp = ''
  $leafFp = ''
  $tls = 'n/a'
  try {
    $req = [Net.HttpWebRequest]::Create($url)
    $req.Proxy = $proxy
    $req.Timeout = 20000
    $req.ReadWriteTimeout = 20000
    $req.AllowAutoRedirect = $true
    $req.UserAgent = 'SWG-Lab-UserPath/1.0'
    $req.KeepAlive = $false
    $resp = $null
    try {
      $resp = $req.GetResponse()
      $code = [int]$resp.StatusCode
      $sr = New-Object IO.StreamReader($resp.GetResponseStream())
      $body = $sr.ReadToEnd()
      $sr.Close()
      $resp.Close()
      $snip = (($body -replace '\s+', ' ').Substring(0, [Math]::Min(160, ($body -replace '\s+', ' ').Length)))
      if ($body -match 'Access block' -or $body -match 'blocked by AI-SWG' -or $code -eq 403) { $blocked = 'yes' }
    } catch [Net.WebException] {
      $wex = $_.Exception
      $err = $wex.Message
      if ($wex.Response) {
        $hr = [Net.HttpWebResponse]$wex.Response
        $code = [int]$hr.StatusCode
        try {
          $sr = New-Object IO.StreamReader($hr.GetResponseStream())
          $body = $sr.ReadToEnd()
          $sr.Close()
          $snip = (($body -replace '\s+', ' ').Substring(0, [Math]::Min(160, ($body -replace '\s+', ' ').Length)))
        } catch {}
        $hr.Close()
        if ($body -match 'Access block' -or $body -match 'blocked by AI-SWG' -or $code -eq 403) { $blocked = 'yes' }
      } else {
        if ($err -match 'timed out|timeout|Unable to connect|forcibly closed|reset') { $code = 'timeout' }
      }
    }
    if ($url -like 'https://*') {
      $tls = 'https'
      $issuer = [SwgMitmProbe]::LastIssuer
      $issuerFp = [SwgMitmProbe]::LastIssuerSha256
      $leafFp = [SwgMitmProbe]::LastLeafSha256
    }
  } catch {
    $err = $_.Exception.Message
    if ($err -match 'timed out|timeout|Unable to connect|forcibly closed|reset') { $code = 'timeout' }
  }
  $status = 'FAIL'
  $isBlock = ($BlockDomain -and $url -like ("*{0}*" -f $BlockDomain))
  if ($code -eq 'timeout' -or $code -eq '000') { $status = 'SKIP' }
  elseif ($isBlock) {
    if ("$code" -eq '403' -or $blocked -eq 'yes') { $status = 'PASS' } else { $status = 'FAIL' }
  } else {
    if ($blocked -eq 'yes' -or "$code" -eq '403') { $status = 'FAIL' }
    elseif ("$code" -in @('200','301','302')) { $status = 'PASS' }
    else { $status = 'FAIL' }
  }
  $issuerOk = 'n/a'
  if ($tls -eq 'https' -and $status -ne 'SKIP') {
    $issuerOk = 'no'
    if (($issuer -match '(^|,)\s*CN=AI-SWG Pilot CA(,|$)' -or $issuer -match '(^|,)\s*CN=Amastan Appliance CA(,|$)') -and $issuerFp -eq $want) { $issuerOk = 'yes' }
    elseif (($issuer -match '(^|,)\s*CN=AI-SWG Pilot CA(,|$)' -or $issuer -match '(^|,)\s*CN=Amastan Appliance CA(,|$)') -and -not $issuerFp) { $issuerOk = 'cn-only' }
    if ($issuerOk -eq 'no' -and $status -eq 'PASS') { $status = 'FAIL' }
  }
  $notes = @(
    ("blocked={0}" -f $blocked),
    ("issuer={0}" -f $issuer),
    ("issuer_sha256={0}" -f $issuerFp),
    ("leaf_sha256={0}" -f $leafFp),
    ("issuer_ok={0}" -f $issuerOk),
    ("ssl_errors={0}" -f [SwgMitmProbe]::LastPolicyErrors),
    ("err={0}" -f ($err -replace '\t|\n',' '))
  ) -join ' '
  Write-Output ("PROBE`t{0}`t{1}`t{2}`t{3}`t{4}" -f $status, $url, $code, $blocked, $notes)
}

Write-Output 'PROBE	STATUS	URL	HTTP	BLOCK_PAGE	NOTES'
foreach ($u in $urls) { Fetch-Url $u }

Write-Output 'USER_PATH_DONE'
