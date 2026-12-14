#!/usr/bin/env python3
"""Browse pipeline URLs on WinVM01 via Edge headless + system proxy; save screenshots."""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DOMAINS = ROOT / "scripts" / "data" / "pipeline_domains.json"

BLOCK_MARKERS = (
    "blocked by ai security gateway",
    "blocked by policy",
    "submit appeal",
    "request a review",
    "classification service unavailable",
)


def classify(expect: str, blocked: bool, err: str, has_shot: bool) -> tuple[str, str, str]:
    if err and expect == "block":
        return "ok", "", "expected failure"
    if err and expect == "allow":
        return "error", err[:160], "transport error"
    if expect == "allow" and blocked:
        return "false_positive", "safe site blocked by gateway", ""
    if expect == "allow" and not has_shot:
        return "error", "no screenshot produced", ""
    if expect == "block" and not blocked and has_shot:
        return "false_negative", "test URL allowed", ""
    if expect == "block" and blocked:
        return "ok", "", "blocked as expected"
    return "ok", "", "loaded"


def run_one(
    *,
    ip: str,
    user: str,
    password: str,
    proxy_host: str,
    proxy_port: int,
    timeout_sec: int,
    entry: dict,
    retries: int = 3,
) -> dict:
    import winrm

    label = str(entry.get("label") or "site")
    url = str(entry["url"])
    expect = str(entry.get("expect") or "allow")
    safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in label)
    ps = f"""
$ErrorActionPreference = 'Continue'
$proxy = '{proxy_host}:{proxy_port}'
$edge = Join-Path ${{env:ProgramFiles(x86)}} 'Microsoft\\Edge\\Application\\msedge.exe'
if (-not (Test-Path $edge)) {{ $edge = Join-Path $env:ProgramFiles 'Microsoft\\Edge\\Application\\msedge.exe' }}
$audit = 'C:\\ProgramData\\AI-SWG\\site-audit'
New-Item -ItemType Directory -Force -Path $audit | Out-Null
$label = '{safe_label}'
$url = @'
{url}
'@.Trim()
$expect = '{expect}'
$png = Join-Path $audit ($label + '.png')
$dom = Join-Path $audit ($label + '.html')
Remove-Item $png,$dom -Force -ErrorAction SilentlyContinue
$t0 = Get-Date
$bodySnip = ''
$err = ''
$stdout = Join-Path $audit ($label + '.out')
$stderr = Join-Path $audit ($label + '.err')
$args = @('--headless=new','--disable-gpu','--no-sandbox','--window-size=1440,900',
  ('--proxy-server=http://' + $proxy), '--ignore-certificate-errors',
  ('--timeout=' + [string]({timeout_sec} * 1000)), ('--screenshot=' + $png), ('--dump-dom=' + $dom), $url)
try {{
  $p = Start-Process -FilePath $edge -ArgumentList $args -Wait -PassThru -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  if (Test-Path $dom) {{ $raw = Get-Content $dom -Raw -ErrorAction SilentlyContinue; if ($raw) {{ $bodySnip = $raw.Substring(0, [Math]::Min(2500, $raw.Length)) }} }}
  if ($p.ExitCode -ne 0 -and -not (Test-Path $png)) {{ $err = 'edge_exit_' + $p.ExitCode }}
}} catch {{ $err = $_.Exception.Message }}
$elapsed = [int](((Get-Date) - $t0).TotalMilliseconds)
$blocked = $false
if ($bodySnip) {{ $lower = $bodySnip.ToLower(); foreach ($m in @('blocked by ai security gateway','blocked by policy','submit appeal','request a review')) {{ if ($lower.Contains($m)) {{ $blocked = $true; break }} }} }}
$hasShot = Test-Path $png
$status = 'ok'; $anomaly = ''; $note = ''
if ($err -and $expect -eq 'allow') {{ $status = 'error'; $anomaly = $err.Substring(0, [Math]::Min(160, $err.Length)) }}
elseif ($err -and $expect -eq 'block') {{ $status = 'ok'; $note = 'expected failure' }}
elseif ($expect -eq 'allow' -and $blocked) {{ $status = 'false_positive'; $anomaly = 'safe site blocked by gateway' }}
elseif ($expect -eq 'allow' -and -not $hasShot) {{ $status = 'error'; $anomaly = 'no screenshot produced' }}
elseif ($expect -eq 'block' -and -not $blocked -and $hasShot) {{ $status = 'false_negative'; $anomaly = 'test URL allowed' }}
$shotB64 = ''
if (($expect -eq 'allow') -and $hasShot) {{ $shotB64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($png)) }}
$resultFile = Join-Path $audit ($label + '.json')
$obj = [pscustomobject]@{{
  label = '{label}'; url = $url; expect = $expect; status = $status
  elapsed_ms = $elapsed; blocked = $blocked; anomaly = $anomaly; note = $note
  screenshot_b64 = $shotB64
}}
$obj | ConvertTo-Json -Compress | Set-Content -Path $resultFile -Encoding UTF8
Write-Output ('SWG_JSON_BEGIN' + (Get-Content $resultFile -Raw) + 'SWG_JSON_END')
"""
    session = winrm.Session(
        f"http://{ip}:5985/wsman",
        auth=(user, password),
        transport="ntlm",
        server_cert_validation="ignore",
        read_timeout_sec=180,
        operation_timeout_sec=160,
    )
    last_err = ""
    for attempt in range(1, retries + 1):
        try:
            resp = session.run_ps(ps)
            break
        except Exception as exc:
            last_err = str(exc)
            if attempt >= retries:
                raise RuntimeError(f"WinRM failed for {label} after {retries} tries: {last_err}") from exc
            import time

            time.sleep(2 * attempt)
    else:
        raise RuntimeError(f"WinRM failed for {label}: {last_err}")
    out = resp.std_out.decode("utf-8", errors="replace").strip()
    if resp.status_code != 0:
        err = resp.std_err.decode("utf-8", errors="replace")
        raise RuntimeError(f"WinRM failed for {label}: {err[:800]}")
    marker_begin = "SWG_JSON_BEGIN"
    marker_end = "SWG_JSON_END"
    if marker_begin not in out:
        raise RuntimeError(f"No JSON marker for {label}: {out[:800]}")
    payload = out.split(marker_begin, 1)[1].split(marker_end, 1)[0].strip()
    row = json.loads(payload)
    row["label"] = label
    row["url"] = url
    row["expect"] = expect
    return row


def run_batch(
    *,
    ip: str,
    user: str,
    password: str,
    proxy_host: str,
    proxy_port: int,
    timeout_sec: int,
    batch: list[dict],
    retries: int = 3,
) -> list[dict]:
    return [
        run_one(
            ip=ip,
            user=user,
            password=password,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            timeout_sec=timeout_sec,
            entry=entry,
            retries=retries,
        )
        for entry in batch
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="WinVM01 proxy site audit with screenshots")
    parser.add_argument("--domains", type=Path, default=DEFAULT_DOMAINS)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--ip", default=os.getenv("WINVM01_IP", "192.168.122.21"))
    parser.add_argument("--user", default=os.getenv("WINVM01_USER", r"CORP\Administrator"))
    parser.add_argument("--password", default=os.getenv("WINVM01_PASS", "CHANGE_ME_LAB_PASSWORD"))
    parser.add_argument("--proxy-host", default=os.getenv("SWG_LAB_GATEWAY", "192.168.122.1"))
    parser.add_argument("--proxy-port", type=int, default=int(os.getenv("SWG_LAB_GATEWAY_PORT", "8080")))
    parser.add_argument("--batch-size", type=int, default=6)
    parser.add_argument("--timeout-sec", type=int, default=35)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--offset", type=int, default=0, help="Skip first N domains")
    parser.add_argument("--retries", type=int, default=3)
    args = parser.parse_args()

    try:
        import winrm  # noqa: F401
    except ImportError:
        print("Install pywinrm: python3 -m venv /tmp/winrm-venv && /tmp/winrm-venv/bin/pip install pywinrm", file=sys.stderr)
        return 2

    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H%M%SZ")
    out_dir = (args.out or (ROOT / "benchmark-results" / f"winvm01-site-audit-{stamp}")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "screenshots").mkdir(exist_ok=True)

    domains = json.loads(args.domains.read_text(encoding="utf-8"))
    if args.offset > 0:
        domains = domains[args.offset :]
    if args.limit > 0:
        domains = domains[: args.limit]

    print(f"WinVM01={args.ip}  proxy={args.proxy_host}:{args.proxy_port}  sites={len(domains)}")
    print(f"Output={out_dir}\n")

    all_results: list[dict] = []
    for i in range(0, len(domains), args.batch_size):
        batch = domains[i : i + args.batch_size]
        print(f"--- batch {i // args.batch_size + 1} ({len(batch)} sites) ---", flush=True)
        rows = run_batch(
            ip=args.ip,
            user=args.user,
            password=args.password,
            proxy_host=args.proxy_host,
            proxy_port=args.proxy_port,
            timeout_sec=args.timeout_sec,
            batch=batch,
            retries=args.retries,
        )
        for row in rows:
            b64 = row.pop("screenshot_b64", "") or ""
            if b64:
                shot = out_dir / "screenshots" / f"{row['label']}.png"
                shot.write_bytes(base64.b64decode(b64))
                row["screenshot"] = str(shot.relative_to(ROOT))
            all_results.append(row)
            print(
                f"[{row['status']:14}] {row['expect']:5} {row['label']:24} "
                f"{row.get('anomaly') or row.get('note') or ''}"
            )

    false_pos = [r for r in all_results if r["status"] == "false_positive"]
    false_neg = [r for r in all_results if r["status"] == "false_negative"]
    errors = [r for r in all_results if r["status"] == "error"]
    ok = sum(1 for r in all_results if r["status"] == "ok")

    report = {
        "started_at": stamp,
        "vm": args.ip,
        "proxy": f"{args.proxy_host}:{args.proxy_port}",
        "total": len(all_results),
        "ok": ok,
        "false_positive_count": len(false_pos),
        "false_negative_count": len(false_neg),
        "error_count": len(errors),
        "false_positives": false_pos,
        "false_negatives": false_neg,
        "errors": errors,
        "results": all_results,
    }
    (out_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    md = [
        "# WinVM01 site audit",
        "",
        f"- **VM:** {args.ip}",
        f"- **Proxy:** `{args.proxy_host}:{args.proxy_port}`",
        f"- **Sites tested:** {len(all_results)}",
        f"- **OK:** {ok}",
        f"- **False positives:** {len(false_pos)}",
        f"- **False negatives:** {len(false_neg)}",
        f"- **Errors:** {len(errors)}",
        "",
        "## False positives (safe sites blocked)",
        "",
    ]
    if false_pos:
        md.extend(f"- **{r['label']}** — {r['url']}" for r in false_pos)
    else:
        md.append("- None")
    md += ["", "## Screenshots", "", f"See `{out_dir.relative_to(ROOT)}/screenshots/`", ""]
    (out_dir / "REPORT.md").write_text("\n".join(md), encoding="utf-8")

    print(f"\nDone: ok={ok} fp={len(false_pos)} fn={len(false_neg)} err={len(errors)}")
    print(f"Report: {out_dir / 'REPORT.md'}")
    return 0 if not false_pos else 1


if __name__ == "__main__":
    raise SystemExit(main())
