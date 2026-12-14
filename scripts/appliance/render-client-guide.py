#!/usr/bin/env python3
"""Render docs/client-guide/*.md to html/ + combined print HTML + PDF."""
from __future__ import annotations

import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from doc_render_common import build_toc, page_shell, render_body, title_from_md  # noqa: E402

GUIDE = ROOT / "docs" / "client-guide"
HTML = GUIDE / "html"
PDF = HTML / "AI-SWG-Client-Guide.pdf"

PRINT_ORDER = [
    "README.md",
    "01-beginner/01-first-login.md",
    "01-beginner/02-dashboard-tour.md",
    "01-beginner/03-onboarding-wizard.md",
    "02-deployment/01-prerequisites.md",
    "02-deployment/02-install-appliance.md",
    "02-deployment/03-deploy-ha-stack.md",
    "02-deployment/04-client-proxy-and-agent.md",
    "02-deployment/05-verify-deployment.md",
    "03-admin-console/README.md",
    "04-operations/01-backup-restore.md",
    "04-operations/03-troubleshooting.md",
    "05-expert/README.md",
]

NAV = """\
<div class="nav-top">
  <strong>AI-SWG Client Guide</strong> —
  <a href="index.html">Home</a> ·
  <a href="print-all.html">Full guide (print)</a> ·
  <a href="AI-SWG-Client-Guide.pdf">PDF</a>
</div>
"""

PLACEHOLDER_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="800" height="450" viewBox="0 0 800 450">
  <rect width="100%" height="100%" fill="#eef2f7"/>
  <text x="400" y="220" text-anchor="middle" font-family="sans-serif" font-size="20" fill="#64748b">Screenshot — capture on lab appliance</text>
  <text x="400" y="250" text-anchor="middle" font-family="sans-serif" font-size="14" fill="#94a3b8">docs/client-guide/screenshots/</text>
</svg>"""


def fix_img_paths(html_body: str, depth: int) -> str:
    prefix = "../" * depth if depth else ""

    def repl(m: re.Match[str]) -> str:
        src = m.group(2)
        if src.startswith(("http://", "https://", "/")):
            return m.group(0)
        return f'{m.group(1)}{prefix}{src}"'

    return re.sub(r'(src=")([^"]+)"', repl, html_body)


def ensure_placeholders() -> None:
    for rel in PRINT_ORDER:
        md = GUIDE / rel
        if not md.is_file():
            continue
        text = md.read_text(encoding="utf-8")
        for m in re.finditer(r"!\[[^\]]*\]\(([^)]+)\)", text):
            ref = m.group(1).split("#")[0]
            if ref.startswith("http"):
                continue
            target = (md.parent / ref).resolve()
            if target.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"} and not target.is_file():
                svg_path = target.with_suffix(".svg")
                target.parent.mkdir(parents=True, exist_ok=True)
                if not svg_path.is_file():
                    svg_path.write_text(PLACEHOLDER_SVG, encoding="utf-8")


def render_page(md_path: Path, *, depth: int) -> str:
    body = md_path.read_text(encoding="utf-8")
    title = title_from_md(body, md_path.stem.replace("-", " ").title())
    html_body, meta = render_body(body)
    html_body = fix_img_paths(html_body, depth)
    toc_html, _ = build_toc(html_body)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return page_shell(
        title=title,
        kicker="AI-SWG — client & operator guide",
        nav_html=NAV,
        body_html=html_body,
        toc_html=toc_html,
        footer=f"Generated from {md_path.relative_to(GUIDE)} on {generated}.",
        meta=meta,
        md_name=md_path.name,
    )


def build_index(pages: list[tuple[str, Path]]) -> str:
    sections: dict[str, list[str]] = {}
    for rel, md in pages:
        sec = rel.split("/")[0] if "/" in rel else "home"
        label = md.stem.replace("-", " ")
        out = Path(rel).with_suffix(".html")
        sections.setdefault(sec, []).append(
            f'<li><a href="{out}">{label}</a> <span class="badge">{rel}</span></li>'
        )
    parts = ["<h1>AI-SWG Client &amp; Operator Guide</h1>"]
    parts.append(
        '<p><a class="button" href="print-all.html">Open full guide (print-friendly)</a> '
        '<a class="button" href="AI-SWG-Client-Guide.pdf">Download PDF</a></p>'
    )
    order = ["home", "01-beginner", "02-deployment", "03-admin-console", "04-operations", "05-expert"]
    for sec in order:
        if sec not in sections:
            continue
        title = sec.replace("-", " ").title()
        parts.append(f'<h2>{title}</h2><ul class="doclist">{"".join(sections[sec])}</ul>')
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    extra = ".button{display:inline-block;margin:8px 8px 8px 0;padding:10px 16px;background:#1d4ed8;color:#fff!important;border-radius:8px;text-decoration:none}"
    html = page_shell(
        title="Client Guide Index",
        kicker="AI-SWG documentation",
        nav_html=NAV,
        body_html="\n".join(parts),
        toc_html="",
        footer=f"Index generated {generated}.",
    )
    return html.replace("</style>", extra + "\n</style>", 1)


def build_print_all() -> str:
    chunks = ["<h1>AI-SWG Client &amp; Operator Guide (complete)</h1>"]
    chunks.append(
        '<p class="muted">Pilot RC1 — beginner through expert. '
        "Replace placeholder screenshots from the lab.</p><hr/>"
    )
    for rel in PRINT_ORDER:
        md = GUIDE / rel
        if not md.is_file():
            continue
        html_body, _ = render_body(md.read_text(encoding="utf-8"))
        depth = len(Path(rel).parent.parts)
        html_body = fix_img_paths(html_body, depth)
        chunks.append(f'<div class="print-chapter">{html_body}</div>')
        chunks.append('<div style="page-break-after:always"></div>')
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    extra = ".print-chapter{margin-bottom:48px}.button{display:inline-block;padding:10px 16px;background:#1d4ed8;color:#fff!important;border-radius:8px}"
    html = page_shell(
        title="AI-SWG Client Guide — complete",
        kicker="Print / PDF edition",
        nav_html=NAV,
        body_html="\n".join(chunks),
        toc_html="",
        footer=f"Complete guide generated {generated}.",
    )
    return html.replace("</style>", extra + "\n</style>", 1)


def write_pdf() -> None:
    script = """
const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage();
  await p.goto('file:///work/print-all.html', { waitUntil: 'networkidle' });
  await p.pdf({
    path: '/work/AI-SWG-Client-Guide.pdf',
    format: 'A4',
    printBackground: true,
    margin: { top: '20mm', bottom: '20mm', left: '15mm', right: '15mm' },
  });
  await b.close();
})();
"""
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{HTML}:/work",
        "node:20-bookworm",
        "bash",
        "-c",
        "npm init -y >/dev/null 2>&1 && npm install playwright@1.51.0 >/dev/null 2>&1 "
        "&& npx playwright install chromium >/dev/null 2>&1 "
        f"&& node -e {repr(script)}",
    ]
    subprocess.run(cmd, check=True, cwd=str(ROOT))


def main() -> int:
    ensure_placeholders()
    HTML.mkdir(parents=True, exist_ok=True)
    pages: list[tuple[str, Path]] = []
    for rel in PRINT_ORDER:
        md = GUIDE / rel
        if not md.is_file():
            print(f"skip missing {rel}", file=sys.stderr)
            continue
        out = HTML / Path(rel).with_suffix(".html")
        out.parent.mkdir(parents=True, exist_ok=True)
        depth = len(out.relative_to(HTML).parent.parts)
        out.write_text(render_page(md, depth=depth), encoding="utf-8")
        pages.append((rel, md))
        print(f"wrote {out.relative_to(ROOT)}")
    (HTML / "index.html").write_text(build_index(pages), encoding="utf-8")
    (HTML / "print-all.html").write_text(build_print_all(), encoding="utf-8")
    print(f"wrote {HTML.relative_to(ROOT)}/index.html")
    print(f"wrote {HTML.relative_to(ROOT)}/print-all.html")
    print("building PDF via Playwright/Chromium docker...")
    write_pdf()
    print(f"wrote {PDF.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
