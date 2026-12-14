#!/usr/bin/env node
/*
 * appeal_submit.cjs: the browser half of sidecar/tests/test_appeal_https_browser_live.py (W2-PF9).
 *
 * Opens each block page in headless Chromium, writes a reason, presses the form's submit button and,
 * when Chromium stops the post with its "information you're about to submit is not secure" page (a form
 * on an HTTPS page that posts to an http:// address), presses "Send anyway", as a user would. Prints ONE
 * JSON line: {"ok": true, "jobs": [{"url", "interstitial", "final_url", "lang", "dir", "text"}]}.
 *
 *   node appeal_submit.cjs JOB_JSON
 *   JOB_JSON: {"playwright": dir of playwright-core, "chromium": executable, "spki": base64 sha256 of the
 *             test site's public key, "resolve": ["blocked.test", ...] (mapped to 127.0.0.1),
 *             "jobs": [{"url", "locale"}]}
 *
 * Only 127.0.0.1 is reachable: the names in "resolve" map to it, every other name is unresolvable, no
 * proxy. The certificate of the test site is accepted by its public key only, nothing else.
 */
'use strict';

async function main() {
  const job = JSON.parse(process.argv[2] || '{}');
  const { chromium } = require(job.playwright);
  const rules = [...job.resolve.map(h => `MAP ${h} 127.0.0.1`), 'MAP * ~NOTFOUND', 'EXCLUDE 127.0.0.1'].join(', ');
  const browser = await chromium.launch({
    executablePath: job.chromium,
    headless: true,
    args: [`--ignore-certificate-errors-spki-list=${job.spki}`, `--host-resolver-rules=${rules}`, '--no-proxy-server'],
  });
  const out = [];
  try {
    for (const j of job.jobs) {
      const context = await browser.newContext({ locale: j.locale });
      const page = await context.newPage();
      await page.goto(j.url, { waitUntil: 'load' });
      await page.fill('textarea[name=reason]', 'W2-PF9 browser proof');
      await Promise.all([page.waitForLoadState('load').catch(() => {}), page.click('#bp-submit')]);
      await page.waitForTimeout(1000);
      const proceed = await page.$('#proceed-button');
      const interstitial = !!proceed;
      if (proceed) {
        await Promise.all([page.waitForLoadState('load').catch(() => {}), proceed.click()]);
        await page.waitForTimeout(1000);
      }
      const doc = await page.evaluate(() => ({
        lang: document.documentElement.getAttribute('lang') || '',
        dir: document.documentElement.getAttribute('dir') || '',
        text: (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').trim().slice(0, 600),
      })).catch(() => ({ lang: '', dir: '', text: '' }));
      out.push({ url: j.url, interstitial, final_url: page.url(), ...doc });
      await context.close();
    }
  } finally {
    await browser.close();
  }
  process.stdout.write(JSON.stringify({ ok: true, jobs: out }) + '\n');
}

main().catch(e => {
  process.stdout.write(JSON.stringify({ ok: false, error: String(e && e.message || e).slice(0, 2000) }) + '\n');
  process.exit(1);
});
