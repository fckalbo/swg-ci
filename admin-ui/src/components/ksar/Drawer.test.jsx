// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { Drawer } from './Drawer.jsx'
import { ToastProvider } from './ToastProvider.jsx'
import { WebPathDrawer } from '@/features/overview/components/WebPathDrawer.jsx'
import ComputerDetailDrawer from '@/features/computers/ComputerDetailDrawer.jsx'
import { AddRuleDrawer } from '@/features/protect/rules/AddRuleDrawer.jsx'
import { FlagDrawer } from '@/features/data-leaks/FlagDrawer.jsx'
import { WhyVerdictDrawer } from '@/features/investigate/activity/WhyVerdictDrawer.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

/**
 * F-092: Drawer called useId() after `if (!open) return null`, so a Drawer mounted closed and
 * then opened threw React #310 ("Rendered more hooks than during the previous render"), and
 * closing a mounted open one threw #300. Every console drawer is toggled here while mounted,
 * which is how its page uses it (FlaggedTab keeps `selected` while `open` toggles).
 */

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ isAdmin: true, isSuperadmin: false, canPolicyEdit: true, canAuditRead: true }),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async () => ({ data: { available: true, ca_available: true, reason: '' } })),
    post: vi.fn(async () => ({ data: {} })),
  },
}))

vi.mock('@/shared/lib/adminApi.js', async (importOriginal) => ({
  ...(await importOriginal()),
  getWhitelist: vi.fn(async () => ({ domains: [], total: 0 })),
  getBlocklist: vi.fn(async () => ({ domains: [], total: 0 })),
  getSniBypassList: vi.fn(async () => ({ domains: [], total: 0 })),
  getDlpEvent: vi.fn(async () => ({})),
}))

vi.mock('./ToastProvider.jsx', async (importOriginal) => ({
  ...(await importOriginal()),
  useToast: () => vi.fn(),
}))

const STUCK_PC = {
  device_id: 'stuck-1',
  hostname: 'PC-OLD-BUNDLE',
  status: 'active',
  bypass_alert: true,
  proxy_ok: false,
  last_heartbeat: new Date().toISOString(),
  telemetry: { bootstrap_only: true, proxy_ok: false },
}

const FLAG_ROW = {
  timestamp: new Date().toISOString(),
  user_id: 'alex',
  device_id: 'pc-1',
  dest_host: 'example.com',
  case: { case_status: 'open' },
}

const TRAFFIC_ROW = {
  action: 'block',
  destination: 'phish.test',
  url: 'https://phish.test/login',
  timestamp: new Date().toISOString(),
}

const DRAWERS = [
  ['Drawer (portal)', (open, close) => <Drawer open={open} title="Plain drawer" onClose={close}><p>body</p></Drawer>],
  ['Drawer (inline)', (open, close) => <Drawer open={open} inline title="Inline drawer" onClose={close}><p>body</p></Drawer>],
  ['WebPathDrawer (overview "Gateway detail")', (open, close) => (
    <WebPathDrawer open={open} onClose={close} components={[{ id: 'haproxy', status: 'healthy' }]} />
  )],
  ['ComputerDetailDrawer (Computers)', (open, close) => (
    <ComputerDetailDrawer row={STUCK_PC} open={open} onClose={close} locale="en-US" />
  )],
  ['AddRuleDrawer (Rules "Add a rule")', (open, close) => (
    <AddRuleDrawer open={open} onClose={close} canEdit isAdmin />
  )],
  ['FlagDrawer (Data leaks)', (open, close) => <FlagDrawer row={FLAG_ROW} open={open} onClose={close} />],
  ['WhyVerdictDrawer (Activity)', (open, close) => <WhyVerdictDrawer row={TRAFFIC_ROW} open={open} onClose={close} />],
]

function Toggle({ render }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <button type="button" data-testid="toggle" onClick={() => setOpen((v) => !v)}>
        toggle
      </button>
      {render(open, () => setOpen(false))}
    </>
  )
}

const errors = []

function mount(render) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container, {
    onUncaughtError: (error) => errors.push(error),
    onCaughtError: (error) => errors.push(error),
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ToastProvider>
            <Toggle render={render} />
          </ToastProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return { container, unmount: () => act(() => root.unmount()) }
}

const dialogs = () => document.querySelectorAll('[role="dialog"]').length

async function toggle(container) {
  await act(async () => {
    container.querySelector('[data-testid="toggle"]').click()
    await new Promise((r) => setTimeout(r, 0))
  })
}

describe('Drawer: open, close, reopen while mounted (F-092)', () => {
  afterEach(() => {
    errors.length = 0
    document.body.innerHTML = ''
    document.body.style.overflow = ''
  })

  it.each(DRAWERS)('%s', async (_name, render) => {
    const { container, unmount } = mount(render)
    expect(dialogs()).toBe(0)

    await toggle(container)
    expect(errors.map((e) => e.message)).toEqual([])
    expect(dialogs()).toBe(1)

    await toggle(container)
    expect(errors.map((e) => e.message)).toEqual([])
    expect(dialogs()).toBe(0)

    await toggle(container)
    expect(errors.map((e) => e.message)).toEqual([])
    expect(dialogs()).toBe(1)
    unmount()
  })

  it('closing restores the page scroll lock', async () => {
    const { container, unmount } = mount(DRAWERS[0][1])
    await toggle(container)
    expect(document.body.style.overflow).toBe('hidden')
    await toggle(container)
    expect(document.body.style.overflow).toBe('')
    unmount()
  })
})
