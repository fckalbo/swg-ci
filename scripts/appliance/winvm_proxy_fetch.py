"""WinVM proxy fetch helpers — curl.exe via explicit proxy (IWR fails DNS on blocklist hosts)."""

from __future__ import annotations

import re


BLOCK_MARKERS = (
    "access blocked",
    "blocked by ai",
    "blocked by policy",
    "request a review",
    "submit appeal",
    "connect tunnel failed, response 403",
)


def curl_proxy_ps(url: str, proxy: str, *, out_file: str = "tmp-swg-winvm-body.html") -> str:
    """PowerShell snippet: curl.exe -x proxy, write CODE/BLOCKED/LEN lines."""
    safe_url = url.replace("'", "''")
    safe_proxy = proxy.replace("'", "''")
    return f"""
$code = 0; $blocked = $false; $body = ''; $err = ''
$outFile = '{out_file}'
Remove-Item $outFile -ErrorAction SilentlyContinue
$curlOut = curl.exe -sS -o $outFile -w "%{{http_code}}" -x '{safe_proxy}' --max-time 45 '{safe_url}' 2>&1
$curlText = ($curlOut | Out-String).Trim()
if ($curlText -match '^\\d{{3}}$') {{ $code = [int]$curlText }}
elseif ($curlText -match '(\\d{{3}})$') {{ $code = [int]$Matches[1] }}
else {{ $err = $curlText }}
if (Test-Path $outFile) {{ $body = Get-Content $outFile -Raw -ErrorAction SilentlyContinue }}
if (-not $body) {{ $body = $err }}
$l = ($body + ' ' + $curlText).ToLower()
foreach ($m in @('access blocked','blocked by ai','blocked by policy','request a review','submit appeal','connect tunnel failed, response 403')) {{
  if ($l.Contains($m)) {{ $blocked = $true; break }}
}}
if ($code -eq 0 -and $l.Contains('connect tunnel failed, response 403')) {{ $blocked = $true; $code = 403 }}
Write-Output ("CODE=$code BLOCKED=$blocked LEN=$($body.Length)")
"""


def parse_curl_proxy_out(out: str) -> tuple[int, bool, str]:
    m1 = re.search(r"CODE=(\d+)", out)
    m2 = re.search(r"BLOCKED=(True|False)", out, re.I)
    mlen = re.search(r"LEN=(\d+)", out)
    code = int(m1.group(1)) if m1 else 0
    blocked = m2 and m2.group(1).lower() == "true"
    detail = out.strip()
    if mlen:
        detail = f"{detail} body_markers={blocked}"
    if blocked and code == 0:
        code = 403
    return code, blocked, detail


def is_blocked(code: int, blocked: bool) -> bool:
    return blocked or code == 403
