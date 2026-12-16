// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

const statusState = {
  data: { status: 'ok', configured: true, access_enforced: false, access_status: 'reporting_only' },
}

vi.mock('@/features/billing/api/useEntitlements.js', () => ({
  useEntitlements: () => ({ isLoading: false, isShadowItEnabled: true }),
}))

vi.mock('@/features/access/accessApi.js', () => ({
  useZtnaStatus: () => ({ isPending: false, isError: false, data: statusState.data }),
}))

import InternalAppsPage from './InternalAppsPage.jsx'

function renderPage() {
  const el = document.createElement('div')
  document.body.appendChild(el)
  const root = createRoot(el)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <InternalAppsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return { el, root }
}

describe('InternalAppsPage ACCESS honesty', () => {
  beforeEach(() => {
    statusState.data = {
      status: 'ok',
      configured: true,
      access_enforced: false,
      access_status: 'reporting_only',
      revoke_bound_seconds: { sync: 900, sync_held: false, session: 3600 },
    }
  })

  it('status=ok alone does not render ACCESS enforced', () => {
    const { el, root } = renderPage()
    const status = el.querySelector('[data-testid="internal-access-status"]')
    expect(status?.textContent || '').not.toMatch(/are enforced/i)
    expect(el.textContent).not.toMatch(/\bComing\b/)
    root.unmount()
  })

  it('module-off shows not available', () => {
    statusState.data = { status: 'not_configured', configured: false }
    const { el, root } = renderPage()
    expect(el.textContent).toMatch(/not available|off/i)
    root.unmount()
  })

  it('enforced only when API sensors say so', () => {
    statusState.data = {
      status: 'ok',
      configured: true,
      access_enforced: true,
      access_status: 'enforced',
      revoke_bound_seconds: { sync: 900, sync_held: false },
    }
    const { el, root } = renderPage()
    expect(el.querySelector('[data-testid="internal-access-status"]')?.textContent || '').toMatch(
      /enforced/i,
    )
    root.unmount()
  })
})
