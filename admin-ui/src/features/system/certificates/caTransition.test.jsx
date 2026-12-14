// @vitest-environment happy-dom
// W2-PF11 / CTO ruling (23): before a CA switch the confirm dialog says how many enrolled PCs
// have not yet received the new CA (and how many run an agent too old to tell).
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import CertificatesPanels from './CertificatesPanels.jsx'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ isAdmin: true, isSuperadmin: true }) }))

const idleMut = { isPending: false, isError: false, error: null, mutate: vi.fn(), mutateAsync: vi.fn() }

function openConfirm(rotation) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const statusQ = { isPending: false, data: { leaf: { days_left: 30 }, ca: {}, ca_rotation: { status: 'pending_confirm', subject_cn: 'Next CA' } } }
  const trustQ = { isPending: false, data: { endpoints: { stale: 0, unknown: 0, current: 6 }, rotation } }
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <CertificatesPanels statusQ={statusQ} trustQ={trustQ} rotateLeaf={idleMut} startCa={idleMut} confirmCa={idleMut} abortCa={idleMut} onToast={vi.fn()} />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  const btn = [...container.querySelectorAll('button')].find((b) => /switch gateways/i.test(b.textContent || ''))
  expect(btn?.disabled).toBe(false)
  act(() => btn.click())
  return () => root.unmount()
}

describe('CA switch: PCs that have not received the new CA', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('says how many have not and how many cannot tell', () => {
    const cleanup = openConfirm({ staged_ca_sha256: 'ab'.repeat(32), acknowledged: 3, not_acknowledged: 2, unknown: 1 })
    const text = document.body.textContent || ''
    const dialog = document.body.querySelector('[role="alertdialog"], [role="dialog"]')
    expect(dialog).toBeTruthy()
    expect(dialog?.getAttribute('aria-modal')).toBe('true')
    expect(dialog?.getAttribute('aria-labelledby')).toBeTruthy()
    expect(text).toContain('2 enrolled PCs have not yet received the new CA')
    expect(text).toContain('will need re-enrolment')
    expect(text).toContain('1 run an agent too old to tell')
    cleanup()
  })

  it('says all have it when none is missing', () => {
    const cleanup = openConfirm({ staged_ca_sha256: 'ab'.repeat(32), acknowledged: 4, not_acknowledged: 0, unknown: 0 })
    const text = document.body.textContent || ''
    expect(text).toContain('Every enrolled PC has received the new CA')
    cleanup()
  })
})
