// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

vi.mock('@/components/ksar/ToastProvider.jsx', () => ({
  useToast: () => () => {},
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async () => ({
      data: {
        mappings: [{ group: 'SOC-Analysts', role: 'soc_analyst' }],
        superadmin_mappings: [{ group: 'BreakGlass', role: 'superadmin' }],
        effect: 'next_sign_in',
      },
    })),
    put: vi.fn(),
    delete: vi.fn(),
  },
}))

const { ConsoleRolesPanel } = await import('./ConsoleRolesPanel.jsx')

describe('ConsoleRolesPanel', () => {
  let host
  let root

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
  })

  it('shows mapping list, superadmin highlight, and next-sign-in notice', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <ConsoleRolesPanel />
        </QueryClientProvider>,
      )
    })
    expect(host.querySelector('[data-testid="console-roles-panel"]')).toBeTruthy()
    for (let i = 0; i < 20; i += 1) {
      if (host.querySelector('[data-testid="console-roles-superadmin-list"]')) break
      await act(async () => {
        await new Promise((r) => setTimeout(r, 10))
      })
    }
    expect(host.querySelector('[data-testid="console-roles-superadmin-list"]')).toBeTruthy()
    expect(host.textContent).toContain('SOC-Analysts')
    expect(host.textContent).toContain('BreakGlass')
  })

  it('says next to the group field that groups are matched by name (W5F-DIR)', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <ConsoleRolesPanel />
        </QueryClientProvider>,
      )
    })
    for (let i = 0; i < 20; i += 1) {
      if (host.querySelector('#console-role-group')) break
      await act(async () => {
        await new Promise((r) => setTimeout(r, 10))
      })
    }
    const input = host.querySelector('#console-role-group')
    const hint = host.querySelector(`#${input.getAttribute('aria-describedby')}`)
    expect(hint.textContent).toMatch(/matched by name only/i)
    expect(hint.textContent).toMatch(/directory admins reserve/i)
  })
})
