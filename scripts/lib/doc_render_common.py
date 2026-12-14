"""Shared Markdown → HTML rendering for explanations/ and docsV2/."""
from __future__ import annotations

import re
from html import escape

CSS = """\
:root {
  color-scheme: light;
  --bg: #f6f8fb;
  --fg: #0f172a;
  --muted: #475569;
  --border: #dbe3ef;
  --code-bg: #eef2f7;
  --surface: #ffffff;
  --link: #1d4ed8;
  --step-bg: #eff6ff;
  --step-border: #93c5fd;
  --toc-width: 260px;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: "Segoe UI", system-ui, -apple-system, Roboto, Helvetica, Arial, sans-serif;
  font-size: 17px;
  line-height: 1.72;
}
.layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 0;
  max-width: 1180px;
  margin: 0 auto;
  padding: 24px 20px 72px;
}
@media (min-width: 980px) {
  .layout.has-toc { grid-template-columns: var(--toc-width) minmax(0, 1fr); gap: 28px; }
}
.toc {
  display: none;
  position: sticky;
  top: 16px;
  align-self: start;
  max-height: calc(100vh - 32px);
  overflow: auto;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px 16px;
  font-size: 14px;
}
@media (min-width: 980px) { .layout.has-toc .toc { display: block; } }
.toc strong { display: block; margin-bottom: 8px; font-size: 13px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
.toc ol { margin: 0; padding-left: 18px; }
.toc li { margin: 6px 0; }
.toc a { color: var(--muted); }
.toc a:hover { color: var(--link); }
.main { min-width: 0; }
header .kicker {
  color: var(--muted);
  font-size: 12px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
h1, h2, h3, h4 { line-height: 1.3; margin: 32px 0 14px; scroll-margin-top: 20px; }
h1 { font-size: 2rem; margin-top: 0; }
h2 { font-size: 1.45rem; border-bottom: 2px solid var(--border); padding-bottom: 8px; }
h3 { font-size: 1.15rem; color: #1e293b; }
h4 { font-size: 1rem; }
p { margin: 12px 0; }
a { color: var(--link); text-decoration: none; }
a:hover { text-decoration: underline; }
hr { border: 0; border-top: 1px solid var(--border); margin: 28px 0; }
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.92em;
}
pre {
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
  overflow-x: auto;
  line-height: 1.5;
}
code {
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 2px 7px;
}
pre code { background: transparent; border: 0; padding: 0; }
blockquote {
  margin: 18px 0;
  padding: 14px 16px;
  border-left: 4px solid var(--link);
  color: #1e293b;
  background: var(--step-bg);
  border-radius: 0 10px 10px 0;
}
blockquote p:first-child { margin-top: 0; }
blockquote p:last-child { margin-bottom: 0; }
ul, ol { padding-left: 26px; }
li { margin: 8px 0; }
li::marker { color: var(--muted); }
table {
  width: 100%;
  border-collapse: collapse;
  margin: 18px 0;
  font-size: 15px;
  display: block;
  overflow-x: auto;
}
th, td {
  border: 1px solid var(--border);
  padding: 10px 12px;
  vertical-align: top;
  text-align: left;
}
th { background: var(--surface); font-weight: 600; }
tr:nth-child(even) td { background: #f8fafc; }
.nav-top {
  margin-bottom: 20px;
  padding: 12px 16px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  font-size: 14px;
  line-height: 1.6;
}
.meta-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin: 12px 0 20px;
  font-size: 13px;
  color: var(--muted);
}
.meta-bar span {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 4px 10px;
}
.step-card {
  background: var(--surface);
  border: 1px solid var(--step-border);
  border-left: 5px solid var(--link);
  border-radius: 12px;
  padding: 18px 20px 8px;
  margin: 24px 0;
  box-shadow: 0 1px 2px rgba(15,23,42,.04);
}
.step-card > h2, .step-card > h3 {
  border: 0;
  margin-top: 0;
  padding: 0;
}
.step-label {
  display: inline-block;
  font-size: 12px;
  font-weight: 700;
  letter-spacing: .04em;
  text-transform: uppercase;
  color: var(--link);
  margin-bottom: 6px;
}
.footer {
  margin-top: 48px;
  color: var(--muted);
  font-size: 13px;
  border-top: 1px solid var(--border);
  padding-top: 14px;
}
.doclist a { display: inline-block; padding: 6px 0; }
.badge {
  display: inline-block;
  font-size: 12px;
  padding: 2px 8px;
  border: 1px solid var(--border);
  border-radius: 999px;
  color: var(--muted);
  margin-left: 10px;
}
.read-path {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 16px 18px;
  margin: 16px 0 24px;
}
.read-path h3 { margin-top: 0; }
"""

STEP_H2 = re.compile(
    r"<h2 id=\"([^\"]+)\">(?:Step\s+(\d+)\s*[—–-]\s*)?(.+?)</h2>",
    re.IGNORECASE,
)
STEP_H3 = re.compile(
    r"<h3 id=\"([^\"]+)\">(?:Step\s+(\d+)\s*[—–-]\s*)?(.+?)</h3>",
    re.IGNORECASE,
)


def title_from_md(text: str, fallback: str) -> str:
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return fallback


def slugify(text: str) -> str:
    s = re.sub(r"[^\w\s-]", "", text.lower())
    return re.sub(r"[\s_]+", "-", s).strip("-")


def fix_md_links(html: str) -> str:
    html = re.sub(r'href="([^"]+)\.md"', r'href="\1.html"', html)
    html = re.sub(r'href="([^"]+)\.md#', r'href="\1.html#', html)
    html = re.sub(r'href="(\.\./)?docs/', r'href="\1../docsV2/', html)
    return html


def extract_meta(body: str) -> tuple[str, dict[str, str]]:
    meta: dict[str, str] = {}
    lines = body.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines) and lines[i].startswith("**") and ":**" in lines[i]:
        m = re.match(r"\*\*([^*]+):\*\*\s*(.+)", lines[i].strip())
        if m:
            meta[m.group(1).strip()] = m.group(2).strip()
            i += 1
            continue
        break
    if i < len(lines) and lines[i].strip() == "---":
        i += 1
    out.extend(lines[i:])
    return "\n".join(out), meta


def build_toc(html: str, min_level: int = 2, max_level: int = 3) -> tuple[str, str]:
    headings: list[tuple[int, str, str]] = []
    for level in range(min_level, max_level + 1):
        tag = f"h{level}"
        for m in re.finditer(rf"<{tag} id=\"([^\"]+)\">(.+?)</{tag}>", html):
            title = re.sub(r"<[^>]+>", "", m.group(2))
            headings.append((level, m.group(1), title))
    if len(headings) < 3:
        return "", html
    items = []
    for level, hid, title in headings:
        pad = "&nbsp;" * ((level - min_level) * 2)
        items.append(f'<li>{pad}<a href="#{hid}">{escape(title)}</a></li>')
    toc_html = f'<nav class="toc"><strong>On this page</strong><ol>{"".join(items)}</ol></nav>'
    return toc_html, html


def wrap_step_sections(html: str) -> str:
    chunks = re.split(r'(?=<h2 id="[^"]+">)', html)
    out = [chunks[0]]
    for chunk in chunks[1:]:
        m = re.match(
            r'<h2 id="([^"]+)">(?:Step\s+(\d+)\s*[—–-]\s*)?(.+?)</h2>(.*)',
            chunk,
            re.DOTALL,
        )
        if m and m.group(2):
            hid, step_num, title, body = m.group(1), m.group(2), m.group(3), m.group(4)
            out.append(
                f'<section class="step-card"><div class="step-label">Step {step_num}</div>'
                f'<h2 id="{hid}">{title}</h2>{body}</section>'
            )
        else:
            out.append(chunk)
    return "".join(out)


def render_body(body: str, md_extensions: list[str] | None = None) -> str:
    import markdown

    body, meta = extract_meta(body)
    extensions = md_extensions or ["tables", "fenced_code", "toc", "sane_lists", "nl2br"]
    html = markdown.markdown(body, extensions=extensions)
    html = fix_md_links(html)
    html = wrap_step_sections(html)
    return html, meta


def page_shell(
    *,
    title: str,
    kicker: str,
    nav_html: str,
    body_html: str,
    toc_html: str,
    footer: str,
    meta: dict[str, str] | None = None,
    md_name: str = "",
) -> str:
    meta = meta or {}
    meta_bits = []
    for key in ("Who", "Time", "Prerequisite", "Goal"):
        if key in meta:
            meta_bits.append(f"<span><strong>{key}:</strong> {escape(meta[key])}</span>")
    meta_html = f'<div class="meta-bar">{"".join(meta_bits)}</div>' if meta_bits else ""
    md_link = ""
    if md_name:
        md_link = f' · <a href="../{md_name}">Read Markdown</a>' if "explanations" in footer or "explanations" in kicker.lower() else ""
        if not md_link and md_name:
            md_link = f' · Source: <code>{md_name}</code>'
    has_toc = "has-toc" if toc_html else ""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{escape(title)}</title>
<style>{CSS}</style>
</head>
<body>
  <div class="layout {has_toc}">
    {toc_html}
    <div class="main">
      <header><p class="kicker">{escape(kicker)}</p></header>
      {nav_html}
      {meta_html}
      {body_html}
      <div class="footer">{footer}{md_link}</div>
    </div>
  </div>
</body>
</html>
"""
