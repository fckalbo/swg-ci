import fs from "node:fs"
import path from "node:path"
import { execSync } from "node:child_process"
import { fileURLToPath } from "node:url"
import { test } from "@playwright/test"
import { ensureLoggedIn } from "./ui-fixtures"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const outRoot = path.resolve(__dirname, "../../docs/video/pilot-2026-07/scenes")
const metaRoot = path.resolve(__dirname, "../../docs/video/pilot-2026-07")
const ALLOW_DOMAIN = "example.com"
const BLOCK_DOMAIN = "video-demo-block.example.com"
const PROXY = process.env.E2E_PROXY_URL || "http://127.0.0.1:80"

function shot(page: import("@playwright/test").Page, name: string) {
  const target = path.join(outRoot, name)
  fs.mkdirSync(path.dirname(target), { recursive: true })
  return page.screenshot({ path: target, fullPage: false })
}

function terminalHtml(lines: string): string {
  const body = lines.replace(/</g, "&lt;")
  return `<!doctype html><html><body style="margin:0;background:#0b1220;color:#e2e8f0;font:14px/1.45 ui-monospace,monospace"><pre style="padding:24px;margin:0;white-space:pre-wrap">${body}</pre></body></html>`
}

test.describe("video demo screenshots", () => {
  test.use({ viewport: { width: 1440, height: 900 } })

  test("A — system / opening slides", async ({ page }) => {
    await page.setContent(
      `<!doctype html><html><body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#0b1220 0%,#1e3a5f 100%);font-family:system-ui,sans-serif;color:#f8fafc"><div style="text-align:center"><div style="font-size:14px;letter-spacing:.2em;text-transform:uppercase;color:#94a3b8;margin-bottom:16px">Pilot walkthrough</div><h1 style="font-size:48px;margin:0 0 12px;font-weight:700">AI-SWG</h1><p style="font-size:20px;color:#cbd5e1;margin:0">Secure Web Gateway</p></div></body></html>`,
    )
    await shot(page, "01-title-card.png")

    const arch = [
      "Client browser",
      "    |",
      "    v",
      "HAProxy :80  (front door)",
      "    |",
      "    v",
      "Envoy + Wasm filter",
      "    |",
      "    v",
      "Sidecar policy engine",
      "  - blocklist / allowlist",
      "  - overrides + ML classify",
      "    |",
      "    +--> ALLOW --> upstream",
      "    +--> BLOCK --> 403 block page",
    ].join("\n")
    await page.setContent(terminalHtml(arch))
    await shot(page, "02-architecture-diagram.png")

    const dockerPsPath = path.join(metaRoot, ".docker-ps.txt")
    const dockerPs = fs.existsSync(dockerPsPath)
      ? fs.readFileSync(dockerPsPath, "utf8")
      : "(docker output unavailable — run docker ps on host before capture)"
    await page.setContent(terminalHtml(dockerPs))
    await shot(page, "03-docker-healthy.png")

    const allowCurl = execSync(
      `curl -x ${PROXY} -s -o /dev/null -w "HTTP %{http_code}\\n" http://${ALLOW_DOMAIN}/`,
      { encoding: "utf8" },
    )
    await page.setContent(
      terminalHtml(
        `$ curl -x ${PROXY} -s -o /dev/null -w "HTTP %{http_code}\\n" http://${ALLOW_DOMAIN}/\n${allowCurl}`,
      ),
    )
    await shot(page, "04-proxy-smoke-allow.png")
  })

  test("B — admin console", async ({ page }) => {
    await page.goto("/login")
    await page.locator("#swg-pass").fill("")
    await shot(page, "05-admin-login.png")

    await ensureLoggedIn(page)

    await page.goto("/")
    await page.getByRole("heading", { name: "Security overview", level: 1 }).waitFor({ timeout: 30_000 })
    await shot(page, "06-dashboard-overview.png")

    await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight * 0.45))
    await page.waitForTimeout(800)
    await shot(page, "07-dashboard-traffic.png")

    await page.goto(`/policies?q=${encodeURIComponent(BLOCK_DOMAIN)}`)
    await page.getByRole("heading", { name: "Policy manager", level: 1 }).waitFor({ timeout: 20_000 })
    await page.getByRole("tab", { name: /blocklist/i }).click()
    await page.getByText(BLOCK_DOMAIN).first().waitFor({ timeout: 20_000 })
    await shot(page, "08-policies-blocklist.png")

    await page.goto("/policies")
    await page.getByRole("tab", { name: /whitelist/i }).click()
    await page.waitForTimeout(600)
    await shot(page, "09-policies-whitelist.png")

    await page.goto("/traffic")
    await page.getByRole("heading", { name: "Traffic decisions", level: 1 }).waitFor({ timeout: 20_000 })
    await page.waitForTimeout(2500)
    await shot(page, "10-traffic-decisions.png")

    await page.goto("/wildcards?tab=review")
    await page.getByRole("heading", { name: /Access review/i, level: 1 }).waitFor({ timeout: 20_000 })
    await shot(page, "11-appeals-queue.png")

    await page.goto("/audit")
    await page.getByRole("heading", { name: "Admin audit", level: 1 }).waitFor({ timeout: 20_000 })
    await shot(page, "12-audit-chain.png")

    await page.goto("/health")
    await page.getByRole("heading", { name: "Health", level: 1 }).waitFor({ timeout: 20_000 })
    await page.getByRole("tab", { name: "Service status" }).click()
    await page.getByText("Working").first().waitFor({ timeout: 25_000 })
    await shot(page, "13-health-status.png")

    await page.goto("/tools/test-url")
    await page.getByRole("heading", { name: /Test URL/i, level: 1 }).waitFor({ timeout: 20_000 })
    await page.locator("#test-url").fill(`http://${ALLOW_DOMAIN}`)
    await page.getByRole("button", { name: /^Test$/i }).click()
    await page.getByText(/allow/i).first().waitFor({ timeout: 20_000 })
    await shot(page, "14-test-url-tool.png")
  })

  test("C — data plane allow/block", async ({ page, browser }) => {
    await ensureLoggedIn(page)

    execSync(`curl -s -o /dev/null -x ${PROXY} http://${ALLOW_DOMAIN}/`, { stdio: "ignore" })
    execSync(`curl -s -o /dev/null -x ${PROXY} http://${BLOCK_DOMAIN}/`, { stdio: "ignore" })
    await page.waitForTimeout(2000)

    const proxyCtx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      proxy: { server: PROXY },
    })
    const proxyPage = await proxyCtx.newPage()
    await proxyPage.goto(`http://${ALLOW_DOMAIN}`, { timeout: 30_000 })
    await shot(proxyPage, "15-browser-allow.png")
    await proxyCtx.close()

    const blockCtx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      proxy: { server: PROXY },
    })
    const blockPage = await blockCtx.newPage()
    await blockPage.goto(`http://${BLOCK_DOMAIN}`, { timeout: 30_000 })
    await blockPage.getByText(/access blocked|blocked/i).first().waitFor({ timeout: 15_000 })
    await shot(blockPage, "16-browser-block-page.png")
    await blockCtx.close()

    await page.goto(`/policies?q=${encodeURIComponent(BLOCK_DOMAIN)}`)
    await page.getByRole("tab", { name: /blocklist/i }).click()
    await page.getByText(BLOCK_DOMAIN).first().waitFor({ timeout: 20_000 })
    const row = page.locator("tr", { hasText: BLOCK_DOMAIN }).first()
    await row.scrollIntoViewIfNeeded()
    await shot(page, "17-admin-blocklist-entry.png")

    await page.goto("/traffic")
    await page.getByRole("heading", { name: "Traffic decisions", level: 1 }).waitFor({ timeout: 20_000 })
    const blockRow = page.locator("table tbody tr", { hasText: BLOCK_DOMAIN }).first()
    if (await blockRow.count()) {
      await blockRow.scrollIntoViewIfNeeded()
    }
    await shot(page, "18-traffic-block-verdict.png")

    await page.goto("/tools/test-url")
    await page.getByRole("heading", { name: /Test URL/i, level: 1 }).waitFor({ timeout: 20_000 })
    await page.locator("#test-url").fill(`http://${ALLOW_DOMAIN}`)
    await page.getByRole("button", { name: /^Test$/i }).click()
    await page.getByText(/allow/i).first().waitFor({ timeout: 20_000 })
    await shot(page, "19-classify-api-allow.png")

    await page.locator("#test-url").fill(`http://${BLOCK_DOMAIN}`)
    await page.getByRole("button", { name: /^Test$/i }).click()
    await page.getByText(/block/i).first().waitFor({ timeout: 20_000 })
    await shot(page, "20-classify-api-block.png")
  })

  test("D — closing slide", async ({ page }) => {
    await page.setContent(
      `<!doctype html><html><body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#0f172a 0%,#14532d 100%);font-family:system-ui,sans-serif;color:#f8fafc"><div style="text-align:center;max-width:640px;padding:32px"><h1 style="font-size:40px;margin:0 0 16px">Pilot ready</h1><p style="font-size:18px;color:#d1fae5;margin:0 0 24px">Block threats at the edge. Govern policy in one console. Prove every decision.</p><p style="font-size:14px;color:#86efac;margin:0">Contact your AI-SWG team for lab onboarding.</p></div></body></html>`,
    )
    await shot(page, "24-closing-cta.png")
  })
})
