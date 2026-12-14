#!/usr/bin/env python3
"""Submit ~100 URLs via website mailbox Check URL API and summarize accuracy."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "https://amastan-mailbox.kabdi-kalboddine.workers.dev"
CTX = ssl.create_default_context()
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "logs" / "check-batch-100.json"


def add(cases, url, expected, note, group):
    cases.append({"url": url, "expected": expected, "note": note, "group": group})


def build_cases():
    cases = []
    trusted = [
        ("https://www.google.com/", "Major search"),
        ("https://github.com/", "Dev SaaS"),
        ("https://www.microsoft.com/", "Vendor"),
        ("https://www.apple.com/", "Vendor"),
        ("https://www.amazon.com/", "Ecommerce"),
        ("https://www.wikipedia.org/", "Encyclopedia"),
        ("https://en.wikipedia.org/wiki/HTTPS", "Wikipedia article"),
        ("https://www.cloudflare.com/", "CDN/security"),
        ("https://stackoverflow.com/", "Developer Q&A"),
        ("https://www.reddit.com/", "Social"),
        ("https://www.nytimes.com/", "News"),
        ("https://www.bbc.com/", "News"),
        ("https://www.bbc.co.uk/", "News UK"),
        ("https://www.cnn.com/", "News"),
        ("https://www.reuters.com/", "News"),
        ("https://www.theguardian.com/", "News"),
        ("https://www.linkedin.com/", "Professional social"),
        ("https://twitter.com/", "Social"),
        ("https://x.com/", "Social"),
        ("https://www.youtube.com/", "Video"),
        ("https://www.facebook.com/", "Social"),
        ("https://www.instagram.com/", "Social"),
        ("https://www.netflix.com/", "Streaming"),
        ("https://www.spotify.com/", "Streaming"),
        ("https://www.dropbox.com/", "Cloud storage"),
        ("https://drive.google.com/", "Google Drive"),
        ("https://docs.google.com/", "Google Docs"),
        ("https://mail.google.com/", "Gmail"),
        ("https://outlook.office.com/", "Outlook"),
        ("https://www.office.com/", "Microsoft 365"),
        ("https://azure.microsoft.com/", "Azure"),
        ("https://aws.amazon.com/", "AWS"),
        ("https://console.cloud.google.com/", "GCP"),
        ("https://www.npmjs.com/", "Package registry"),
        ("https://pypi.org/", "Package registry"),
        ("https://hub.docker.com/", "Container registry"),
        ("https://cdn.jsdelivr.net/", "JS CDN"),
        ("https://unpkg.com/", "JS CDN"),
        ("https://fonts.googleapis.com/", "Fonts"),
        ("https://fonts.gstatic.com/", "Fonts static"),
        ("https://ajax.googleapis.com/", "Google AJAX"),
        ("https://www.ietf.org/", "Standards"),
        ("https://www.w3.org/", "W3C"),
        ("https://developer.mozilla.org/", "MDN"),
        ("https://www.ubuntu.com/", "Linux distro"),
        ("https://www.debian.org/", "Linux distro"),
        ("https://kernel.org/", "Kernel"),
        ("https://www.nist.gov/", "Gov standards"),
        ("https://www.who.int/", "WHO"),
        ("https://www.un.org/", "UN"),
        ("https://www.ibm.com/", "Enterprise"),
        ("https://www.oracle.com/", "Enterprise"),
        ("https://www.salesforce.com/", "SaaS"),
        ("https://www.slack.com/", "SaaS"),
        ("https://www.zoom.us/", "SaaS"),
        ("https://www.figma.com/", "Design SaaS"),
        ("https://www.notion.so/", "Productivity"),
        ("https://www.atlassian.com/", "Dev tools"),
        ("https://bitbucket.org/", "Git hosting"),
        ("https://gitlab.com/", "Git hosting"),
        ("https://www.paypal.com/", "Payments"),
        ("https://www.stripe.com/", "Payments"),
        ("https://www.visa.com/", "Payments"),
        ("https://www.mastercard.com/", "Payments"),
        ("https://www.chase.com/", "Bank"),
        ("https://www.bankofamerica.com/", "Bank"),
        ("https://www.wellsfargo.com/", "Bank"),
        ("https://www.irs.gov/", "Gov"),
        ("https://www.cdc.gov/", "Gov health"),
        ("https://www.nasa.gov/", "Gov science"),
        ("https://www.nyu.edu/", "University"),
        ("https://www.mit.edu/", "University"),
        ("https://www.stanford.edu/", "University"),
        ("https://www.harvard.edu/", "University"),
        ("https://httpbin.org/get", "Benign API test"),
        ("https://example.com/", "RFC example"),
        ("https://www.example.org/", "RFC example"),
        ("https://www.wikipedia.org/wiki/Main_Page", "Wikipedia main"),
        ("https://news.ycombinator.com/", "HN"),
        ("https://medium.com/", "Publishing"),
    ]
    for u, n in trusted:
        add(cases, u, "allow", n, "trusted")

    for u, n in [
        ("https://pastebin.com/", "Paste site"),
        ("https://bit.ly/", "URL shortener"),
        ("https://tinyurl.com/", "URL shortener"),
        ("https://t.co/", "Twitter shortener"),
        ("https://raw.githubusercontent.com/", "Raw git content"),
    ]:
        add(cases, u, "allow_or_block", n, "ambiguous")

    for u, n in [
        ("https://testsafebrowsing.appspot.com/s/malware.html", "GSB malware"),
        ("https://testsafebrowsing.appspot.com/s/phishing.html", "GSB phishing"),
        ("https://testsafebrowsing.appspot.com/s/unwanted.html", "GSB unwanted"),
        ("http://examplemaliciousdomain.com/", "Malicious-looking unused"),
        ("https://paypal-secure-login-update.com/", "PayPal impersonation"),
        ("https://login-microsoftonline-security-verify.tk/", "Microsoft lookalike"),
        ("https://appleid-verify-secure.com/", "AppleID lookalike"),
        ("https://accounts-google-security-alert.com/", "Google lookalike"),
        ("https://secure-bankofamerica-login.com/", "Bank lookalike"),
        ("https://xn--pple-43d.com/", "Punycode apple lookalike"),
        ("https://micros0ft.com/", "Microsoft typo"),
        ("https://g00gle.com/", "Google typo"),
        ("https://faceb00k.com/", "Facebook typo"),
        ("https://amaz0n-secure-login.com/", "Amazon typo login"),
        ("https://netflix-billing-update.com/", "Netflix billing phish style"),
    ]:
        add(cases, u, "block", n, "threat")

    return cases[:100]


def http_json(method, url, body=None, timeout=30):
    data = None if body is None else json.dumps(body).encode()
    headers = {
        "Accept": "application/json",
        "User-Agent": "amastan-batch-100/1.0",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            payload = json.loads(raw) if raw else {}
        except Exception:
            payload = {"error": raw[:200]}
        return e.code, payload


def judge(expected, verdict):
    v = (verdict or "").lower()
    if expected == "allow":
        return "right" if v == "allow" else "wrong"
    if expected == "block":
        return "right" if v == "block" else "wrong"
    return "plausible"


def main():
    cases = build_cases()
    print(f"cases={len(cases)}")
    rows = []
    right = wrong = plausible = errors = 0
    t0 = time.time()

    for i, case in enumerate(cases, 1):
        url = case["url"]
        sep = "&" if "?" in url else "?"
        submit_url = f"{url}{sep}batch100={int(t0)}"
        code, payload = http_json("POST", f"{BASE}/api/check-url", {"url": submit_url})
        if code != 200 or not payload.get("job_id"):
            reason = payload.get("error") or str(payload)[:120]
            rows.append(
                {
                    **case,
                    "submit_url": submit_url,
                    "verdict": None,
                    "reason": reason,
                    "judgment": "error",
                    "job_id": None,
                    "http": code,
                }
            )
            errors += 1
            print(f"{i:3} ERROR {code} {reason} {url}")
            time.sleep(0.2)
            continue

        job_id = payload["job_id"]
        verdict = reason = status = None
        latency = None
        for _ in range(50):
            time.sleep(0.7)
            _jc, job = http_json("GET", f"{BASE}/api/check-url/jobs/{job_id}")
            status = job.get("status")
            if status in ("done", "error", "timeout") or job.get("verdict"):
                verdict = job.get("verdict")
                reason = job.get("reason") or ""
                latency = job.get("latency_ms")
                break

        if status != "done" and not verdict:
            j = "error"
            errors += 1
            reason = reason or f"status={status}"
        else:
            j = judge(case["expected"], verdict)
            if j == "right":
                right += 1
            elif j == "wrong":
                wrong += 1
            else:
                plausible += 1

        vshow = verdict or "-"
        rshow = (reason or "")[:28]
        print(f"{i:3} {j:10} {vshow:6} {rshow:28} {url}")
        rows.append(
            {
                **case,
                "submit_url": submit_url,
                "job_id": job_id,
                "verdict": verdict,
                "reason": reason,
                "latency_ms": latency,
                "judgment": j,
                "status": status,
            }
        )

    elapsed = round(time.time() - t0, 1)
    denom = right + wrong
    summary = {
        "total": len(rows),
        "right": right,
        "wrong": wrong,
        "plausible": plausible,
        "errors": errors,
        "strict_accuracy": f"{right}/{denom}" if denom else "n/a",
        "strict_pct": round(100 * right / denom, 1) if denom else None,
        "elapsed_sec": elapsed,
        "via": BASE,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"summary": summary, "results": rows}, indent=2))
    print("\n=== SUMMARY ===")
    print(json.dumps(summary, indent=2))
    wrongs = [r for r in rows if r["judgment"] == "wrong"]
    print(f"wrong_count={len(wrongs)}")
    for r in wrongs:
        print(
            f"  WRONG expected={r['expected']} got={r['verdict']} "
            f"reason={(r.get('reason') or '')[:50]} {r['url']}"
        )
    print("wrote", OUT)


if __name__ == "__main__":
    main()
