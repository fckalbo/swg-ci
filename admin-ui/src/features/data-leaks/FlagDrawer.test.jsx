// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { FlagDrawer } from './FlagDrawer.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

const t = i18n.getFixedT('en-US', 'dataleaks')

vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useToast: () => vi.fn(),
  }
})

function renderDrawer(row) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ToastProvider>
            <FlagDrawer row={row} open onClose={() => {}} />
          </ToastProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return { container, cleanup: () => root.unmount() }
}

describe('FlagDrawer render', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('shows evidence-not-configured copy when no evidence_uri', () => {
    const { container, cleanup } = renderDrawer({
      timestamp: new Date().toISOString(),
      user_id: 'alex',
      device_id: 'pc-1',
      dest_host: 'example.com',
      case: { case_status: 'open' },
    })
    expect(document.body.textContent).toContain(t('evidenceNotConfigured'))
    cleanup()
  })
})

describe('FlagDrawer: the reason the employee typed (AG-03)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('shows the justification as text, never as markup', () => {
    const { cleanup } = renderDrawer({
      timestamp: new Date().toISOString(),
      user_id: 'alex',
      device_id: 'pc-1',
      channel: 'endpoint',
      risk_action: 'justify',
      scan_path: 'endpoint_justify',
      justification: 'Board pack for the auditor <img src=x onerror="window.__pwned=1">',
      case: { case_status: 'open' },
    })
    const text = document.body.textContent || ''
    expect(text).toContain(t('justification'))
    expect(text).toContain('Board pack for the auditor <img src=x onerror="window.__pwned=1">')
    expect(document.querySelector('[data-testid="dlp-flag-drawer"] img')).toBeNull()
    expect(window.__pwned).toBeUndefined()
    cleanup()
  })

  it('an older agent that sent no reason is not shown as if the user wrote "user_justified"', () => {
    const { cleanup } = renderDrawer({
      timestamp: new Date().toISOString(),
      user_id: 'alex',
      device_id: 'pc-1',
      channel: 'endpoint',
      justification: 'user_justified',
      case: { case_status: 'open' },
    })
    const text = document.body.textContent || ''
    expect(text).toContain(t('justificationNotSent'))
    expect(text).not.toContain('user_justified')
    cleanup()
  })

  it('no justification section for a flag without one', () => {
    const { cleanup } = renderDrawer({
      timestamp: new Date().toISOString(),
      user_id: 'alex',
      device_id: 'pc-1',
      dest_host: 'example.com',
      case: { case_status: 'open' },
    })
    expect(document.querySelector('[data-testid="dlp-flag-justification"]')).toBeNull()
    cleanup()
  })
})
