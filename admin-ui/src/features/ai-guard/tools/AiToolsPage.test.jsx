// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import AiToolsPage from './AiToolsPage.jsx'

const t = i18n.getFixedT('en-US')

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const { getAiTools, patchAiTool, getHonesty } = vi.hoisted(() => ({
  getAiTools: vi.fn(), patchAiTool: vi.fn(), getHonesty: vi.fn(),
}))
let canPolicyEdit = true

vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ canPolicyEdit }) }))
vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (url) => (url === '/api/v1/honesty/status' ? getHonesty() : getAiTools(url)).then((data) => ({ data })),
    patch: (url, body) => patchAiTool(decodeURIComponent(url.split('/').pop()), body).then((data) => ({ data })),
  },
}))

const TODAY = { checked: 5, blocked: 2, recorded: 1, cannot_check: 0 }
const RISK = {
  trains_on_data: 'Synthetic note one',
  data_location: 'Synthetic note two',
  company_plan: 'Synthetic note three',
  tenant_header: 'Synthetic note four',
  as_of: '2026-01-02',
  source: 'https://example.test/policy',
}
const payload = () => ({
  revision: 4,
  apps: [
    { id: 'claude', name: 'Claude', class: 'chat', hosts: ['claude.example'], mode: 'check', fail_mode: 'open',
      warn_level: 'record', cannot_check: 'block', coverage: 'not_inspected', note: '', risk: RISK, today: TODAY },
    { id: 'gpt', name: 'Synthetic GPT', class: 'api', hosts: ['gpt.example'], mode: 'check', fail_mode: 'closed',
      warn_level: 'block', cannot_check: 'record', coverage: 'universal', note: '', risk: null, today: TODAY },
    { id: 'off', name: 'Synthetic Off', class: 'coding', hosts: ['off.example'], mode: 'allow', fail_mode: 'open',
      warn_level: 'record', cannot_check: 'block', coverage: 'not_checked', note: '', risk: null, today: TODAY },
    { id: 'blk', name: 'Synthetic Blk', class: 'mcp', hosts: ['blk.example'], mode: 'block', fail_mode: 'open',
      warn_level: 'record', cannot_check: 'block', coverage: 'blocked', note: '', risk: null, today: TODAY },
  ],
})

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <AiToolsPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}
const settle = () => act(async () => { await new Promise((r) => setTimeout(r, 30)) })
const change = async (el, value) => {
  await act(async () => {
    const proto = Object.getPrototypeOf(el)
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, value)
    el.dispatchEvent(new Event('change', { bubbles: true }))
  })
}
// Buttons that render only after a query resolves: poll (up to ~2 s) instead of a fixed settle().
const clickText = async (text, timeoutMs = 2000) => {
  const find = () => [...document.querySelectorAll('button')].find((x) => x.textContent === text)
  const deadline = Date.now() + timeoutMs
  let b = find()
  while (!b) {
    if (Date.now() > deadline) throw new Error(`button "${text}" did not appear within ${timeoutMs} ms`)
    await act(async () => { await new Promise((r) => setTimeout(r, 20)) })
    b = find()
  }
  await act(async () => { b.click() })
}

describe('AiToolsPage', () => {
  beforeEach(() => {
    canPolicyEdit = true
    getAiTools.mockResolvedValue(payload())
    patchAiTool.mockResolvedValue({ revision: 5 })
    getHonesty.mockResolvedValue({ sensors: [] })
  })
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('renders one row per app with its coverage', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.querySelectorAll('tbody tr').length).toBe(4)
    const claude = [...container.querySelectorAll('tbody tr')].find((r) => r.textContent.includes('Claude'))
    expect(claude.textContent).toContain('Not checked: on the never-inspect list')
    expect(container.textContent).toContain('Checked (general reader)')
    expect(container.textContent).toContain('Blocked by the AI guard')
    expect(container.textContent).toContain('Not checked (allowed)')
    expect(container.textContent).toContain('Chat app')
    expect(container.textContent).toContain(t('ai.tools.honesty'))
    expect(container.textContent).toContain(
      'Checks what is sent to AI tools, on your appliance, at the level shown for each tool, and stops or warns on sensitive data.',
    )
    expect(container.textContent).toContain('Every tool is read with the general reader in this release')
    const link = container.querySelector('a[href="/data-leaks?channel=ai_prompt"]')
    expect(link.textContent).toBe('See AI events in Data leaks')
    cleanup()
  })

  it('a read-only role sees values, not selects', async () => {
    canPolicyEdit = false
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.querySelectorAll('select, [role="combobox"]').length).toBe(0)
    expect(container.textContent).toContain('Let through')
    expect(container.textContent).toContain('Refuse')
    expect(container.textContent).not.toContain('(open)')
    expect(container.textContent).not.toContain('(closed)')
    expect(container.textContent).not.toContain('(record)')
    expect(container.textContent).not.toContain('(block)')
    cleanup()
  })

  it('changing a mode asks, then sends the revision', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    await change(container.querySelector('select[aria-label="Mode: Claude"]'), 'block')
    expect(patchAiTool).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain('Block Claude for everyone? Every request to it is refused by the AI guard.')
    await clickText('Block')
    await settle()
    expect(patchAiTool).toHaveBeenCalledWith('claude', { revision: 4, mode: 'block' })
    cleanup()
  })

  it('option labels carry no suffix', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    const opts = (label) =>
      [...container.querySelector(`select[aria-label="${label}"]`).options].map((o) => o.textContent)
    expect(opts('If the AI guard stops: Claude')).toEqual(['Let through', 'Refuse'])
    expect(opts('Warnings: Claude')).toEqual(['Record and let through', 'Block'])
    cleanup()
  })

  it('a safe change sends at once, and Refuse asks first', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    await change(container.querySelector('select[aria-label="Mode: Claude"]'), 'allow')
    await settle()
    expect(patchAiTool).toHaveBeenCalledWith('claude', { revision: 4, mode: 'allow' })
    patchAiTool.mockClear()
    await change(container.querySelector('select[aria-label="If the AI guard stops: Claude"]'), 'closed')
    expect(patchAiTool).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain('If the AI guard stops, Claude stops working for everyone until it is back.')
    await clickText('Refuse')
    await settle()
    expect(patchAiTool).toHaveBeenCalledWith('claude', { revision: 4, fail_mode: 'closed' })
    cleanup()
  })

  it('a stale revision reloads and says so', async () => {
    patchAiTool.mockRejectedValue({ response: { status: 409, data: { detail: { code: 'stale_revision' } } } })
    const { container, cleanup } = renderPage()
    await settle()
    expect(getAiTools).toHaveBeenCalledTimes(1)
    await change(container.querySelector('select[aria-label="Warnings: Claude"]'), 'block')
    await settle()
    expect(getAiTools).toHaveBeenCalledTimes(2)
    expect(document.body.textContent).toContain(
      'Someone else changed the AI settings. The page now shows the latest version.',
    )
    cleanup()
  })

  it('a block-mode tool whose sites are not inspected never reads blocked, and its confirm says so', async () => {
    const p = payload()
    p.apps[3] = { ...p.apps[3], coverage: 'block_not_enforced', inspected: false }
    p.apps[0] = { ...p.apps[0], inspected: false }
    getAiTools.mockResolvedValue(p)
    const { container, cleanup } = renderPage()
    await settle()
    const blk = [...container.querySelectorAll('tbody tr')].find((r) => r.textContent.includes('Synthetic Blk'))
    expect(blk.textContent).toContain("Not blocked: this tool's sites are not inspected")
    expect(container.textContent).not.toContain('Blocked by the AI guard')
    await change(container.querySelector('select[aria-label="Mode: Claude"]'), 'block')
    expect(document.body.textContent).toContain(
      "Set Claude to block? Not blocked: this tool's sites are not inspected, so the AI guard never sees its requests and cannot refuse them.",
    )
    expect(document.body.textContent).not.toContain('Every request to it is refused by the AI guard.')
    cleanup()
  })

  it('while the AI guard is not answering, a banner shows and no chip reads checked or blocked', async () => {
    getHonesty.mockResolvedValue({ sensors: [{ id: 'ai_guard_health', status: 'ok' }, { id: 'ai_guard_cluster', status: 'down' }] })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.querySelector('[role="alert"]').textContent).toBe(
      'The AI guard is not answering right now: each AI tool follows its "If the AI guard stops" setting.',
    )
    expect(container.textContent).not.toContain('Checked (general reader)')
    expect(container.textContent).not.toContain('Blocked by the AI guard')
    expect(container.textContent.split('Not checked right now: the AI guard is not answering').length - 1).toBe(2)
    expect(container.textContent).toContain('Not checked: on the never-inspect list')
    cleanup()
  })

  it('an unknown or unreadable guard row shows no banner', async () => {
    for (const honesty of [{ sensors: [{ id: 'ai_guard_health', status: 'unknown' }] }, null]) {
      if (honesty) getHonesty.mockResolvedValue(honesty)
      else getHonesty.mockRejectedValue(new Error('down'))
      const { container, cleanup } = renderPage()
      await settle()
      expect(container.textContent).not.toContain('The AI guard is not answering right now')
      expect(container.textContent).toContain('Checked (general reader)')
      cleanup()
    }
  })

  it('risk notes say not reviewed when absent', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    const rows = [...container.querySelectorAll('tbody tr')]
    expect(rows.find((r) => r.textContent.includes('Synthetic GPT')).textContent).toContain('Not reviewed yet')
    const claude = rows.find((r) => r.textContent.includes('Claude'))
    expect(claude.textContent).not.toContain('Not reviewed yet')
    expect(claude.textContent).toContain('Synthetic note four')
    expect(claude.querySelector('a[href="https://example.test/policy"]')).toBeTruthy()
    cleanup()
  })
})
