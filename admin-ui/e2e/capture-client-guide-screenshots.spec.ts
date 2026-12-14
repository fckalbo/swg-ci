import fs from "node:fs"
import path from "node:path"
import { execSync } from "node:child_process"
import { fileURLToPath } from "node:url"
import { test } from "@playwright/test"
import { ensureLoggedIn } from "./ui-fixtures"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const outRoot = path.resolve(__dirname, "../../docs/client-guide/screenshots")

function shot(page: import("@playwright/test").Page, rel: string) {
  const target = path.join(outRoot, rel)
  fs.mkdirSync(path.dirname(target), { recursive: true })
  return page.screenshot({ path: target, fullPage: false })
}

test.describe("client guide screenshots", () => {
  test.use({ viewport: { width: 1440, height: 900 } })

  test("capture admin UI screens", async ({ page }) => {
    await page.goto("/login")
    await shot(page, "01-beginner/01-login.png")

    await ensureLoggedIn(page)
    await page.goto("/")
    await page.getByRole("heading", { name: "Security overview", level: 1 }).waitFor({ timeout: 30_000 })
    await shot(page, "01-beginner/02-dashboard.png")

    await page.goto("/onboarding")
    await page.getByText(/license/i).first().waitFor({ timeout: 20_000 })
    await shot(page, "01-beginner/03-onboarding-license.png")

    await page.goto("/policies")
    await page.getByText(/blocklist/i).first().waitFor({ timeout: 20_000 })
    await shot(page, "03-admin-console/policies-blocklist.png")
  })

  test("capture terminal screens", async ({ page }) => {
    const dockerPs = execSync(
      "docker ps --format \"table {{.Names}}\\t{{.Status}}\\t{{.Ports}}\"",
      { encoding: "utf8" },
    )
    await page.setContent(
      `<!doctype html><html><body style="margin:0;background:#0b1220;color:#e2e8f0;font:14px/1.4 ui-monospace,monospace"><pre style="padding:24px;margin:0">${dockerPs.replace(/</g, "&lt;")}</pre></body></html>`,
    )
    await shot(page, "02-deployment/01-docker-ps.png")

    const proxyHint = [
      "# Windows VM proxy (lab)",
      "Proxy: 192.168.122.79:3128",
      "PAC URL: http://192.168.122.79:8081/proxy.pac",
      "Verify: curl -x http://192.168.122.79:3128 https://example.com -I",
    ].join("\n")
    await page.setContent(
      `<!doctype html><html><body style="margin:0;background:#0b1220;color:#e2e8f0;font:14px/1.4 ui-monospace,monospace"><pre style="padding:24px;margin:0">${proxyHint}</pre></body></html>`,
    )
    await shot(page, "02-deployment/02-winvm-proxy.png")
  })
})
