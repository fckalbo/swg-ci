"""Byte-stable block page assets (CSP hashes).

The page puts each asset between its tags with nothing around it (``<style>STYLES</style>``,
``<script>SCRIPT</script>``): a browser hashes the exact text between the tags, so the hashes below
are the ones it computes (W2-PF4: W2-P's page added white space and every browser refused both).
"""

from __future__ import annotations

import base64
import hashlib

BLOCK_PAGE_STYLES = """body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 2rem;
      background: #0b1220; color: #e2e8f0; line-height: 1.5; }
    .card { max-width: 40rem; margin: 0 auto; background: linear-gradient(145deg, #152238, #1a2744);
      border: 1px solid #2d3f5c; border-radius: 14px; padding: 1.75rem 2rem; box-shadow: 0 16px 48px rgba(0,0,0,.45); }
    .badge { display: inline-block; font-size: 0.7rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
      color: #5eead4; border: 1px solid #14b8a6; border-radius: 999px; padding: 0.2rem 0.65rem; margin-bottom: 0.75rem; }
    h1 { font-size: 1.15rem; margin: 0 0 1rem; font-weight: 600; color: #f8fafc; overflow-wrap: anywhere; }
    .meta { font-size: 0.875rem; color: #94a3b8; margin: 0.4rem 0; }
    .meta strong { color: #cbd5e1; }
    .ref-row { display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap; margin: 0.35rem 0 0.75rem; }
    code.ref { font-family: ui-monospace, monospace; font-size: 0.85em; background: #0b1220; padding: 0.2rem 0.45rem;
      border-radius: 6px; border: 1px solid #334155; direction: ltr; unicode-bidi: isolate; }
    button.copy { margin: 0; padding: 0.25rem 0.55rem; font-size: 0.8rem; background: transparent; border: 1px solid #475569; color: #94a3b8; }
    label { display: block; font-size: 0.875rem; color: #94a3b8; margin-bottom: 0.35rem; }
    input[type=text], textarea { width: 100%; box-sizing: border-box; padding: 0.55rem 0.65rem; border-radius: 8px;
      border: 1px solid #475569; background: #0b1220; color: #e2e8f0; font-size: 0.95rem; }
    textarea { min-height: 5rem; resize: vertical; }
    button { margin-top: 1rem; background: linear-gradient(90deg, #0d9488, #0891b2); color: #fff; border: none;
      padding: 0.6rem 1.2rem; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 0.95rem; }
    button:hover { filter: brightness(1.08); }
    button.secondary { margin-top: 0.75rem; background: transparent; border: 1px solid #38bdf8; color: #7dd3fc; }
    button.secondary:disabled { opacity: 0.55; cursor: wait; }
    .hint { font-size: 0.8rem; color: #94a3b8; margin-top: 0.75rem; }
    .rbi-msg { font-size: 0.85rem; margin-top: 0.5rem; color: #fca5a5; min-height: 1.2em; }
    .divider { margin-top: 1.25rem; padding-top: 1rem; border-top: 1px solid #2d3f5c; }"""

BLOCK_PAGE_BOOT_SCRIPT = """(function() {
  // The page arrives in the reader's language (W2-PF4): this script translates nothing. It wires the
  // copy button with the texts the page carries, then marks the card ready. The remote-browser
  // button is a plain form post (W3-R1 r4): nothing here calls the appliance.
  var card = document.getElementById("bp-root");
  if (!card) return;
  var copy = card.dataset;
  var copyBtn = document.getElementById("bp-copy");
  if (copyBtn) {
    copyBtn.addEventListener("click", function() {
      var ref = document.getElementById("bp-ref");
      if (!ref) return;
      function done() {
        copyBtn.textContent = copy.copied || "";
        setTimeout(function() { copyBtn.textContent = copy.copyRef || ""; }, 1500);
      }
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(ref.textContent || "").then(done, function() {});
        return;
      }
      var range = document.createRange();
      range.selectNodeContents(ref);
      var sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      try { if (document.execCommand("copy")) done(); } catch (e) {}
    });
  }
  card.setAttribute("data-ready", "1");
})();"""


def _b64_sha256(data: str) -> str:
    return base64.b64encode(hashlib.sha256(data.encode("utf-8")).digest()).decode("ascii")


BLOCK_PAGE_SCRIPT_CSP = f"'sha256-{_b64_sha256(BLOCK_PAGE_BOOT_SCRIPT)}'"
BLOCK_PAGE_STYLE_CSP = f"'sha256-{_b64_sha256(BLOCK_PAGE_STYLES)}'"
