import { chromium } from 'playwright'

const ports = process.argv.slice(2).map(Number).filter(Boolean)
const targets = ports.length ? ports : [5173, 5176]

const browser = await chromium.launch({ headless: true })
for (const port of targets) {
  const page = await browser.newPage()
  const errors = []
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`))
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(`console: ${m.text()}`)
  })
  try {
    await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: 'networkidle', timeout: 20000 })
    await page.waitForTimeout(2500)
    const rootHtml = await page.locator('#root').innerHTML().catch(() => '')
    const text = await page.locator('body').innerText().catch(() => '')
    console.log(`\n=== http://127.0.0.1:${port}/ ===`)
    console.log('root innerHTML length:', rootHtml.length)
    console.log('body text (first 200):', JSON.stringify(text.slice(0, 200)))
    if (errors.length) {
      console.log('ERRORS:')
      for (const e of errors.slice(0, 8)) console.log(' ', e)
    } else {
      console.log('ERRORS: none')
    }
  } catch (e) {
    console.log(`\n=== http://127.0.0.1:${port}/ ===`)
    console.log('NAV_FAIL:', e.message)
  }
  await page.close()
}
await browser.close()
