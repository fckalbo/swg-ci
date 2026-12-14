#!/usr/bin/env node
/*
 * audit_browser.cjs: the browser hook of audit_regressions.py (console checks R24 and R25).
 *
 * It reads ONE JSON job on stdin, drives headless Chromium against the console with the session the
 * job carries, and prints ONE JSON result line on stdout. Nothing else goes to stdout; one line on
 * stderr says which Chromium it used. Only for a disposable test appliance, like the script itself.
 *
 *   node tests/productization/vm/audit_browser.cjs < job.json
 *   node tests/productization/vm/audit_browser.cjs --find-browser    (which Chromium would be used; starts nothing)
 *
 * Job (audit_regressions.py, Ctx.browser):
 *   base        "https://127.0.0.1:19843"   the console's own address; the only one the browser may reach
 *   cookie      {"name": "swg_admin_session", "value": "..."}   the session; never printed or logged
 *   locale      "en-US"
 *   timeout_ms  per step
 *   ca_file     the appliance certificate authority (PEM). Required for an https base, here or in
 *               AMASTAN_CA_FILE. There is no insecure switch.
 *   steps       [{"op": ...}, ...]
 *
 * Steps and what each result adds to {"op", "ok", "url", "page_errors"} ("error" when ok is false):
 *   goto {path}          open base + path, wait for the page and its first requests; adds "status"
 *   click {name}         click the first button (else link) whose accessible name matches the regular
 *                        expression NAME, case-insensitive
 *   ready                "ok" once the page heading (<h1>) or the role-denied notice is visible;
 *                        value "heading" | "role_denied"
 *   find {name}          "value": count of visible+enabled buttons/links matching NAME (no click)
 *   count {selector}     "value": elements matching the CSS selector (waits up to 2 s for the first one)
 *   text                 "text": the visible text of the page
 *   wait_text {text}     wait until TEXT is visible; "text": the visible text of the page at that moment
 *   rows_with {text}     "rows": the text of each table row that contains TEXT
 *   download {name}      click the button (else link) matching NAME and take the download; "text" (the
 *                        file, UTF-8), "filename", "bytes"
 *   screenshot {file}    only when a job asks: writes a PNG to the absolute path FILE (never overwrites),
 *                        and only of /rules or /activity. Any other page is refused: sign-in, set-up and
 *                        account pages can show passwords, one-time codes and recovery codes.
 *   "page_errors" are the uncaught errors and console.error lines since the step before (React reports
 *   an error its boundary caught with console.error). After a goto that failed, the steps up to the
 *   next goto are answered "skipped" at once.
 *
 * Result: {"ok": true, "steps": [one per step], "browser": {"source", "path", "version"},
 *          "blocked_requests": N, "blocked_hosts": [...]}
 * Any error of the hook itself (bad job, no CA, certificate not verified, no Chromium, a crash):
 *   {"ok": false, "error": "..."} and a non-zero exit (2 bad job or usage, 1 anything else). A step
 *   that fails is a result ("ok": false in that step), not a hook error. Nothing here ever means PASS:
 *   the script decides from the steps.
 *
 * Certificate: the hook first opens a TLS connection itself and verifies the console's chain against
 * CA_FILE, name check skipped as the script does (the forward address is not in the certificate).
 * Chromium is then told to accept exactly the public key that was verified
 * (--ignore-certificate-errors-spki-list); any other certificate is refused. Without that pin Chromium
 * refuses the appliance certificate, so nothing is switched off when the check fails.
 *
 * Network: requests to any origin other than BASE are aborted and counted, every other host name is
 * unresolvable (--host-resolver-rules), no proxy is used (--no-proxy-server), service workers are off.
 *
 * Chromium, in this order: PLAYWRIGHT_CHROMIUM_EXECUTABLE, CHROME_BIN, the browser installed for
 * playwright-core (its headless shell, else its Chromium), then chromium / chromium-browser /
 * google-chrome / google-chrome-stable on PATH. playwright-core comes from AMASTAN_PLAYWRIGHT_PATH (a
 * node_modules directory), else admin-ui/node_modules of this repository. Temporary files (profile,
 * the download) go under TMPDIR and are removed when the browser closes.
 */
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');

const REPO = path.resolve(__dirname, '..', '..', '..');
const OPS = ['goto', 'click', 'ready', 'find', 'count', 'text', 'wait_text', 'rows_with', 'download', 'screenshot'];
const SCREENSHOT_PATHS = ['/rules', '/activity'];
const SYSTEM_BROWSERS = ['chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable'];
const MAX_JOB_BYTES = 1024 * 1024;
const MAX_STEPS = 50;
const MAX_TEXT = 20000;
const MAX_DOWNLOAD_BYTES = 8 * 1024 * 1024;
const MAX_ROWS = 50;
const MAX_ROW_TEXT = 1000;
const MAX_PAGE_ERRORS = 20;
const MAX_ERROR_TEXT = 300;
const COUNT_SETTLE_MS = 2000;
const GOTO_SETTLE_MS = 5000;
const LAUNCH_ALLOWANCE_MS = 45000;

class HookError extends Error {
  constructor(message, exitCode = 1) {
    super(message);
    this.exitCode = exitCode;
  }
}

const bad = (message) => new HookError(message, 2);

let secret = ''; // the session cookie value, once the job is read: scrubbed from everything written
let browser = null;

function scrub(value) {
  if (typeof value === 'string') return secret ? value.split(secret).join('[redacted]') : value;
  if (Array.isArray(value)) return value.map(scrub);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, scrub(v)]));
  }
  return value;
}

function note(text) {
  process.stderr.write(`audit_browser: ${scrub(String(text))}\n`);
}

function oneLine(text, max = MAX_ERROR_TEXT) {
  return String(text == null ? '' : text).replace(/\s+/g, ' ').trim().slice(0, max);
}

/** The first line of a Playwright error, without its call log. */
function why(err) {
  return oneLine(String((err && err.message) || err).split('\n')[0]);
}

// ----------------------------------------------------------------------------- job

function readStdin() {
  return new Promise((resolve, reject) => {
    if (process.stdin.isTTY) return reject(bad('no job on stdin (one JSON document; see the header of this file)'));
    const chunks = [];
    let size = 0;
    process.stdin.on('data', (c) => {
      size += c.length;
      if (size > MAX_JOB_BYTES) reject(bad(`the job on stdin is larger than ${MAX_JOB_BYTES} bytes`));
      else chunks.push(c);
    });
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', (e) => reject(bad(`cannot read stdin (${e.code || e.message})`)));
  });
}

function str(v) {
  return typeof v === 'string' && v.length > 0;
}

function parseJob(raw) {
  let job;
  try {
    job = JSON.parse(raw);
  } catch {
    throw bad('the job on stdin is not JSON');
  }
  if (!job || typeof job !== 'object' || Array.isArray(job)) throw bad('the job must be a JSON object');
  const cookie = job.cookie;
  if (!cookie || !str(cookie.name) || !str(cookie.value)) throw bad('job.cookie needs a name and a value');
  secret = cookie.value;
  if (!/^[A-Za-z0-9_.-]+$/.test(cookie.name)) throw bad('job.cookie.name is not a cookie name');

  let base;
  try {
    base = new URL(job.base);
  } catch {
    throw bad('job.base is not a URL');
  }
  if (!['http:', 'https:'].includes(base.protocol)) throw bad('job.base must be http:// or https://');
  if (base.username || base.password) throw bad('job.base must not carry credentials');
  if (base.pathname !== '/' || base.search || base.hash) throw bad('job.base must be scheme://host:port with no path');

  const locale = job.locale === undefined ? 'en-US' : job.locale;
  if (!str(locale) || !/^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$/.test(locale)) throw bad('job.locale is not a locale tag');
  const timeout = job.timeout_ms === undefined ? 15000 : job.timeout_ms;
  if (!Number.isFinite(timeout) || timeout < 1000 || timeout > 120000) throw bad('job.timeout_ms must be 1000 to 120000');
  if (job.ca_file !== undefined && !str(job.ca_file)) throw bad('job.ca_file must be a file path');

  if (!Array.isArray(job.steps) || !job.steps.length) throw bad('job.steps must be a list with at least one step');
  if (job.steps.length > MAX_STEPS) throw bad(`job.steps has more than ${MAX_STEPS} steps`);
  const steps = job.steps.map((st, i) => {
    const at = `step ${i + 1}`;
    if (!st || typeof st !== 'object' || !OPS.includes(st.op)) {
      throw bad(`${at}: unknown op ${oneLine(JSON.stringify(st && st.op), 40)} (known: ${OPS.join(', ')})`);
    }
    const out = { op: st.op };
    if (st.op === 'goto') {
      if (!str(st.path) || !st.path.startsWith('/') || st.path.startsWith('//') || /[\\\s]/.test(st.path)) {
        throw bad(`${at}: goto needs a path on the console that starts with one "/"`);
      }
      const target = new URL(st.path, base);
      if (target.origin !== base.origin) throw bad(`${at}: goto must stay on the console's own address`);
      out.url = target.href;
    } else if (st.op === 'click' || st.op === 'download' || st.op === 'find') {
      if (!str(st.name)) throw bad(`${at}: ${st.op} needs a name (a regular expression for the accessible name)`);
      try {
        out.name = new RegExp(st.name, 'i');
      } catch {
        throw bad(`${at}: ${st.op} name is not a regular expression`);
      }
    } else if (st.op === 'count') {
      if (!str(st.selector)) throw bad(`${at}: count needs a selector`);
      out.selector = st.selector;
    } else if (st.op === 'wait_text' || st.op === 'rows_with') {
      if (!str(st.text)) throw bad(`${at}: ${st.op} needs a text`);
      out.text = st.text;
    } else if (st.op === 'screenshot') {
      if (!str(st.file) || !path.isAbsolute(st.file) || !st.file.toLowerCase().endsWith('.png')) {
        throw bad(`${at}: screenshot needs file, an absolute path that ends in .png`);
      }
      out.file = st.file;
    }
    return out;
  });
  return { base, cookie, locale, timeout, caFile: job.ca_file || process.env.AMASTAN_CA_FILE || '', steps };
}

// ----------------------------------------------------------------------------- certificate

const TLS_VERIFY_CODES = /CERT|SELF_SIGNED|UNABLE_TO|ISSUER|SIGNATURE|ERR_OSSL|ERR_TLS|ERR_SSL/;

/** The CA to verify an https console against. No CA is an error: there is no insecure switch. */
function readCa(base, caFile) {
  if (!caFile) {
    throw new HookError(
      `no CA file for ${base.origin}: the job has no ca_file and AMASTAN_CA_FILE is not set. ` +
        'The hook does not browse an https console without the appliance CA; there is no insecure switch',
    );
  }
  let ca;
  try {
    ca = fs.readFileSync(caFile);
  } catch (e) {
    throw new HookError(`cannot read the CA file ${caFile} (${e.code || 'error'})`);
  }
  if (!/-----BEGIN CERTIFICATE-----/.test(ca.toString('latin1'))) {
    throw new HookError(`the CA file ${caFile} holds no PEM certificate`);
  }
  return ca;
}

/** Verify the console's chain against CA (no name check) and return the leaf's SPKI SHA-256, base64. */
function verifiedSpkiPin(base, ca, caFile, timeout) {
  const host = base.hostname.replace(/^\[|\]$/g, '');
  const port = Number(base.port || 443);
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      sock.destroy();
      fn(v);
    };
    const sock = tls.connect({
      host,
      port,
      ca,
      rejectUnauthorized: true,
      // The forward address is not in the certificate: the chain is verified, the name is not
      // (audit_regressions.py does the same with check_hostname = False).
      checkServerIdentity: () => undefined,
      servername: net.isIP(host) ? undefined : host,
    });
    sock.setTimeout(Math.min(timeout, 10000), () =>
      finish(reject, new HookError(`no TLS answer from the console at ${base.host} within ${Math.min(timeout, 10000)} ms`)),
    );
    sock.once('secureConnect', () => {
      try {
        const leaf = sock.getPeerX509Certificate();
        if (!sock.authorized || !leaf) throw new Error('not verified');
        const spki = leaf.publicKey.export({ type: 'spki', format: 'der' });
        finish(resolve, crypto.createHash('sha256').update(spki).digest('base64'));
      } catch (e) {
        finish(reject, new HookError(`could not read the console's verified certificate (${oneLine(e.message, 80)})`));
      }
    });
    sock.once('error', (e) => {
      const code = e.code || oneLine(e.message, 80);
      finish(
        reject,
        new HookError(
          // The cause first: the script shows the first 120 characters of a hook error.
          TLS_VERIFY_CODES.test(String(code))
            ? `the console's certificate does not verify (${code}) against the CA file ${caFile}; console ${base.host}`
            : `no TLS connection to the console at ${base.host} (${code})`,
        ),
      );
    });
  });
}

// ----------------------------------------------------------------------------- Chromium

function loadPlaywright() {
  const dirs = [];
  if (process.env.AMASTAN_PLAYWRIGHT_PATH) dirs.push(process.env.AMASTAN_PLAYWRIGHT_PATH);
  else dirs.push(path.join(REPO, 'admin-ui', 'node_modules'));
  for (const dir of dirs) {
    const entry = path.join(dir, 'playwright-core');
    if (fs.existsSync(path.join(entry, 'package.json'))) {
      try {
        return require(entry);
      } catch (e) {
        throw new HookError(`cannot load playwright-core from ${dir} (${oneLine(e.message, 120)})`);
      }
    }
  }
  throw new HookError(
    `playwright-core not found in ${dirs.join(', ')}: install the admin-ui dependencies ` +
      'or name a node_modules directory with AMASTAN_PLAYWRIGHT_PATH',
  );
}

function isExecutableFile(p) {
  try {
    fs.accessSync(p, fs.constants.X_OK);
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

/** playwright-core's headless shell of the same revision as its Chromium (a sibling directory). */
function headlessShellFor(fullPath) {
  let dir = path.dirname(fullPath);
  let rev = '';
  while (dir !== path.dirname(dir)) {
    const m = /^chromium-(\d+)$/.exec(path.basename(dir));
    if (m) {
      rev = m[1];
      break;
    }
    dir = path.dirname(dir);
  }
  if (!rev) return '';
  const shellDir = path.join(path.dirname(dir), `chromium_headless_shell-${rev}`);
  let subdirs = [];
  try {
    subdirs = fs.readdirSync(shellDir);
  } catch {
    return '';
  }
  for (const sub of subdirs) {
    for (const name of ['chrome-headless-shell', 'headless_shell']) {
      const p = path.join(shellDir, sub, name);
      if (isExecutableFile(p)) return p;
    }
  }
  return '';
}

function findChromium(pw) {
  const tried = [];
  for (const name of ['PLAYWRIGHT_CHROMIUM_EXECUTABLE', 'CHROME_BIN']) {
    const p = process.env[name];
    if (!p) {
      tried.push(`${name} (not set)`);
      continue;
    }
    if (!isExecutableFile(p)) throw new HookError(`${name} names ${p}, which is not an executable file`);
    return { source: `environment variable ${name}`, path: p };
  }
  let full = '';
  try {
    full = pw.chromium.executablePath();
  } catch {
    full = '';
  }
  if (full) {
    const shell = headlessShellFor(full);
    if (shell) return { source: "playwright-core's installed headless shell", path: shell };
    if (isExecutableFile(full)) return { source: "playwright-core's installed Chromium", path: full };
    tried.push(`playwright-core's browser (${full}: not installed)`);
  } else {
    tried.push("playwright-core's browser (no path for this platform)");
  }
  const dirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const name of SYSTEM_BROWSERS) {
    for (const dir of dirs) {
      const p = path.join(dir, name);
      if (isExecutableFile(p)) return { source: `system ${name} on PATH`, path: p };
    }
  }
  tried.push(`${SYSTEM_BROWSERS.join(', ')} on PATH (none)`);
  throw new HookError(
    `no Chromium found. Tried: ${tried.join('; ')}. Install the admin-ui Playwright browser ` +
      '(npx playwright install chromium) or set PLAYWRIGHT_CHROMIUM_EXECUTABLE',
  );
}

// ----------------------------------------------------------------------------- steps

/** Buttons first, then links, by accessible name (regex). */
function byName(page, name) {
  return page.getByRole('button', { name }).or(page.getByRole('link', { name })).first();
}

/** Prefer testid when provided, else role/name — a rename of the visible label must still find the control. */
function byControl(page, st) {
  if (st.testid) {
    return page.getByTestId(st.testid).or(byName(page, st.name || /./));
  }
  return byName(page, st.name);
}

async function visibleText(page) {
  try {
    const text = await page.evaluate(() => (document.body ? document.body.innerText : ''));
    return String(text || '').slice(0, MAX_TEXT);
  } catch (e) {
    return { error: `page text failed: ${why(e)}`, text: '' };
  }
}

/** Let the page finish what a click started (a render, an error boundary) before the next step looks. */
async function settle(page) {
  try {
    await page.evaluate(
      () => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(resolve, 50)))),
    );
  } catch {
    // the page is navigating or gone: the next step reports what it finds
  }
}

async function runStep(st, job, state) {
  const timeout = job.timeout;
  const out = {};
  const page = state.page;
  if (st.op !== 'goto' && !state.opened) {
    return { ok: false, error: 'skipped: the last goto did not open a page' };
  }
  switch (st.op) {
    case 'goto': {
      state.opened = false;
      let response;
      try {
        response = await page.goto(st.url, { timeout, waitUntil: 'load' });
      } catch (e) {
        // Chromium is still loading its own error page, which would interrupt the next goto: start clean.
        await page.close().catch(() => {});
        state.page = await state.newPage();
        return { ok: false, error: `the page did not open: ${why(e)}` };
      }
      state.opened = true;
      // The console decides where a session lands (sign-in, set-up) after its first requests.
      await page.waitForLoadState('networkidle', { timeout: Math.min(timeout, GOTO_SETTLE_MS) }).catch(() => {});
      out.status = response ? response.status() : 0;
      if (out.status >= 400) return { ok: false, error: `the page answered ${out.status}`, ...out };
      return { ok: true, ...out };
    }
    case 'click': {
      try {
        await byControl(page, st).first().click({ timeout });
      } catch (e) {
        const who = st.testid ? `testid ${st.testid} / name ${st.name}` : `named ${st.name}`;
        return { ok: false, error: `no button or link ${who} could be clicked: ${why(e)}` };
      }
      await settle(page);
      return { ok: true };
    }
    case 'ready': {
      // R33 (CTO pf34 round 4): the console page has rendered its heading (PageHeader <h1>). Until then a
      // count of 0 controls means "not rendered yet", never "absent".
      // CTO pf35: a page the role may not open renders RequireRole's notice instead (admin-ui/src/app/
      // RequireRole.jsx: role="alert" holding this exact title, the same in every console locale), which
      // has no <h1>. Only that title counts; any other alert is not "rendered".
      const heading = page.locator('h1').first();
      const denied = page.locator('[role="alert"]').filter({ hasText: 'This page is not allowed for your role' }).first();
      try {
        await heading.or(denied).first().waitFor({ state: 'visible', timeout });
      } catch (e) {
        return { ok: false, error: `the page heading never became visible: ${why(e)}` };
      }
      if (await heading.isVisible().catch(() => false)) return { ok: true, value: 'heading' };
      if (await denied.isVisible().catch(() => false)) return { ok: true, value: 'role_denied' };
      return { ok: false, error: 'the page heading never became visible: it rendered and went away' };
    }
    case 'find': {
      // Non-clicking locator control (R33): count of visible+enabled buttons/links matching name.
      try {
        const loc = byName(page, st.name);
        await loc.first().waitFor({ state: 'attached', timeout: Math.min(timeout, COUNT_SETTLE_MS) }).catch(() => {});
        const n = await loc.count();
        let visibleEnabled = 0;
        for (let i = 0; i < n; i += 1) {
          const el = loc.nth(i);
          if (await el.isVisible().catch(() => false) && await el.isEnabled().catch(() => false)) {
            visibleEnabled += 1;
          }
        }
        return { ok: true, value: visibleEnabled };
      } catch (e) {
        return { ok: false, error: `find failed: ${why(e)}`, value: 0 };
      }
    }
    case 'count': {
      const found = page.locator(st.selector);
      try {
        await found.first().waitFor({ state: 'attached', timeout: Math.min(timeout, COUNT_SETTLE_MS) });
      } catch (e) {
        if (!e || e.name !== 'TimeoutError') return { ok: false, error: `count failed: ${why(e)}` };
      }
      try {
        return { ok: true, value: await found.count() };
      } catch (e) {
        return { ok: false, error: `count failed: ${why(e)}` };
      }
    }
    case 'text': {
      const got = await visibleText(page);
      if (got && typeof got === 'object' && got.error) {
        return { ok: false, error: got.error, text: '' };
      }
      const text = typeof got === 'string' ? got : '';
      if (!String(text).trim()) {
        return { ok: false, error: 'page text is empty (still loading or error page)', text: '' };
      }
      return { ok: true, text };
    }
    case 'wait_text': {
      let error = '';
      try {
        await page.getByText(st.text).first().waitFor({ state: 'visible', timeout });
      } catch (e) {
        error = `the text never became visible: ${why(e)}`;
      }
      const got = await visibleText(page);
      if (got && typeof got === 'object' && got.error) {
        return { ok: false, error: got.error, text: '' };
      }
      out.text = typeof got === 'string' ? got : '';
      if (!error && !String(out.text).trim()) {
        error = 'page text is empty (still loading or error page)';
      }
      return error ? { ok: false, error, ...out } : { ok: true, ...out };
    }
    case 'rows_with': {
      try {
        const rows = await page
          .locator('tr, [role="row"]')
          .filter({ hasText: st.text })
          .evaluateAll((els) => els.map((e) => e.innerText));
        return { ok: true, rows: rows.slice(0, MAX_ROWS).map((r) => String(r).slice(0, MAX_ROW_TEXT)), value: rows.length };
      } catch (e) {
        return { ok: false, error: `could not read the rows: ${why(e)}`, rows: [] };
      }
    }
    case 'download': {
      const waiting = page.waitForEvent('download', { timeout });
      waiting.catch(() => {});
      try {
        await byName(page, st.name).click({ timeout });
      } catch (e) {
        return { ok: false, error: `no button or link named ${st.name} could be clicked: ${why(e)}` };
      }
      let download;
      try {
        download = await waiting;
      } catch {
        return { ok: false, error: `no download started within ${timeout} ms of the click` };
      }
      try {
        const failure = await download.failure();
        if (failure) return { ok: false, error: `the download failed: ${oneLine(failure)}` };
        const file = await download.path();
        const bytes = fs.statSync(file).size;
        const fd = fs.openSync(file, 'r');
        const buf = Buffer.alloc(Math.min(bytes, MAX_DOWNLOAD_BYTES));
        try {
          fs.readSync(fd, buf, 0, buf.length, 0);
        } finally {
          fs.closeSync(fd);
        }
        out.text = buf.toString('utf8').replace(/^\uFEFF/, ''); // a byte order mark is not part of the CSV
        out.filename = oneLine(download.suggestedFilename(), 120);
        out.bytes = bytes;
        if (bytes > buf.length) out.truncated = true;
        return { ok: true, ...out };
      } catch (e) {
        return { ok: false, error: `could not read the download: ${why(e)}` };
      } finally {
        await download.delete().catch(() => {});
      }
    }
    case 'screenshot': {
      let where = '';
      try {
        where = new URL(page.url()).pathname.replace(/\/+$/, '') || '/';
      } catch {
        where = '';
      }
      if (!SCREENSHOT_PATHS.includes(where)) {
        return {
          ok: false,
          error:
            `screenshot refused: ${where || 'this page'} is not one of ${SCREENSHOT_PATHS.join(', ')} ` +
            '(pages that can show passwords, one-time codes or recovery codes are never captured)',
        };
      }
      if (fs.existsSync(st.file)) return { ok: false, error: `screenshot refused: ${st.file} already exists` };
      try {
        const png = await page.screenshot({ type: 'png', timeout });
        fs.writeFileSync(st.file, png, { mode: 0o600, flag: 'wx' });
        return { ok: true, file: st.file, bytes: png.length };
      } catch (e) {
        return { ok: false, error: `screenshot failed: ${why(e)}` };
      }
    }
    default:
      throw new HookError(`unknown op ${st.op}`);
  }
}

// ----------------------------------------------------------------------------- main

async function run(job, pw, found) {
  const https = job.base.protocol === 'https:';
  const args = [
    '--no-proxy-server',
    // Every name but the console's is unresolvable: nothing the page (or the browser) asks for leaves.
    `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE ${job.base.hostname}`,
  ];
  if (https) {
    // Only the public key just verified against the CA is accepted; without this Chromium refuses the console.
    const pin = await verifiedSpkiPin(job.base, job.ca, job.caFile, job.timeout);
    args.push(`--ignore-certificate-errors-spki-list=${pin}`);
  }
  try {
    browser = await pw.chromium.launch({ headless: true, executablePath: found.path, args });
  } catch (e) {
    throw new HookError(`Chromium did not start: ${why(e)} (${found.path})`);
  }
  found.version = browser.version();

  const context = await browser.newContext({
    locale: job.locale,
    serviceWorkers: 'block',
    acceptDownloads: true,
    viewport: { width: 1440, height: 900 },
  });
  const blocked = { count: 0, hosts: new Set() };
  const refuse = (url) => {
    blocked.count += 1;
    try {
      if (blocked.hosts.size < 5) blocked.hosts.add(new URL(url).host);
    } catch {
      // not a URL: counted only
    }
  };
  await context.route('**/*', (route) => {
    let origin = '';
    try {
      origin = new URL(route.request().url()).origin;
    } catch {
      origin = '';
    }
    // A request the page drops meanwhile (a navigation, the end of the run) is not a hook error.
    if (origin === job.base.origin) return route.continue().catch(() => {});
    refuse(route.request().url());
    return route.abort('blockedbyclient').catch(() => {});
  });
  await context.routeWebSocket(/.*/, (ws) => {
    let host = '';
    try {
      host = new URL(ws.url()).host;
    } catch {
      host = '';
    }
    if (host === job.base.host) return ws.connectToServer();
    refuse(ws.url());
    return ws.close();
  });
  await context.addCookies([
    { name: job.cookie.name, value: job.cookie.value, url: `${job.base.origin}/`, httpOnly: true, secure: https, sameSite: 'Strict' },
  ]);

  let errors = [];
  const push = (text) => {
    if (errors.length < MAX_PAGE_ERRORS) errors.push(oneLine(text));
  };
  const newPage = async () => {
    const page = await context.newPage();
    page.setDefaultTimeout(job.timeout);
    page.on('pageerror', (e) => push(`pageerror: ${(e && e.message) || e}`));
    page.on('console', (m) => {
      if (m.type() === 'error') push(`console.error: ${m.text()}`);
    });
    page.on('crash', () => push('the page crashed'));
    return page;
  };

  const state = { opened: false, newPage, page: await newPage() };
  const results = [];
  for (const st of job.steps) {
    let res;
    try {
      res = await runStep(st, job, state);
    } catch (e) {
      if (e instanceof HookError) throw e;
      res = { ok: false, error: `the step failed: ${why(e)}` };
    }
    const pageErrors = errors;
    errors = [];
    results.push({ op: st.op, ...res, url: state.page.url(), page_errors: pageErrors });
  }
  // finish() closes the browser, and with it the profile and the downloads.
  return { ok: true, steps: results, browser: found, blocked_requests: blocked.count, blocked_hosts: [...blocked.hosts] };
}

async function closeBrowser() {
  const b = browser;
  browser = null;
  if (!b) return;
  await Promise.race([b.close().catch(() => {}), new Promise((resolve) => setTimeout(resolve, 5000))]);
}

let finished = false;

/** The one result line, then exit. Only the first call counts (the watchdog may race the run). */
async function finish(result, exitCode) {
  if (finished) return;
  finished = true;
  await closeBrowser();
  process.stdout.write(`${JSON.stringify(scrub(result))}\n`, () => process.exit(exitCode));
}

function fail(err) {
  const exitCode = err instanceof HookError ? err.exitCode : 1;
  const message = err instanceof HookError ? err.message : `hook crashed: ${why(err)}`;
  return finish({ ok: false, error: oneLine(message, 600) }, exitCode || 1);
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(
      'usage: node audit_browser.cjs < job.json     (see the header of this file for the job)\n' +
        '       node audit_browser.cjs --find-browser\n',
    );
    return process.exit(0);
  }
  const unknown = argv.filter((a) => a !== '--find-browser');
  if (unknown.length) throw bad(`unknown argument ${oneLine(unknown[0], 40)} (the job comes on stdin)`);
  if (argv.includes('--find-browser')) {
    const found = findChromium(loadPlaywright());
    note(`Chromium: ${found.path} (${found.source})`);
    return finish({ ok: true, browser: found }, 0);
  }

  const job = parseJob(await readStdin());
  // Before anything is started: an https console without its CA is refused.
  if (job.base.protocol === 'https:') job.ca = readCa(job.base, job.caFile);
  const pw = loadPlaywright();
  const found = findChromium(pw);
  note(`Chromium: ${found.path} (${found.source})`);

  const deadline = LAUNCH_ALLOWANCE_MS + job.steps.length * (job.timeout + GOTO_SETTLE_MS);
  const watchdog = setTimeout(() => {
    fail(new HookError(`the hook did not finish within ${deadline} ms; Chromium was stopped`));
  }, deadline);
  const result = await run(job, pw, found);
  clearTimeout(watchdog);
  return finish(result, 0);
}

for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP']) {
  process.on(sig, () => {
    closeBrowser().finally(() => process.exit(sig === 'SIGINT' ? 130 : 143));
  });
}
process.on('unhandledRejection', (e) => fail(e));
process.on('uncaughtException', (e) => fail(e));

main().catch(fail);
