// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { SetupNetworkTrial } from './SetupNetworkTrial.jsx'
import { markWizardTrialPending, clearWizardTrialPending } from '@/features/setup/lib/trialSession.js'

const getNetworkStatus = vi.fn()
const getNetworkDesired = vi.fn().mockResolvedValue({})
const getNetworkIsolation = vi.fn().mockResolvedValue({})
const postNetworkConfirm = vi.fn().mockResolvedValue({})

vi.mock('@/shared/lib/adminApi.js', () => ({
  getNetworkStatus: (...args) => getNetworkStatus(...args),
  getNetworkDesired: (...args) => getNetworkDesired(...args),
  getNetworkIsolation: (...args) => getNetworkIsolation(...args),
  postNetworkConfirm: (...args) => postNetworkConfirm(...args),
  postNetworkRollback: vi.fn(),
}))

function renderTrial(props = {}) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <SetupNetworkTrial {...props} />
      </QueryClientProvider>,
    )
  })
  return {
    container,
    qc,
    cleanup: () => {
      act(() => root.unmount())
      document.body.innerHTML = ''
    },
  }
}

describe('SetupNetworkTrial', () => {
  beforeEach(() => {
    clearWizardTrialPending()
    getNetworkStatus.mockReset()
  })

  afterEach(() => {
    clearWizardTrialPending()
    document.body.innerHTML = ''
  })

  it('shows inactive copy when no trial is running', async () => {
    getNetworkStatus.mockResolvedValue({ trial_active: false, setup_required: true })
    const { container, cleanup } = renderTrial()
    await vi.waitFor(() => {
      expect(container.textContent).toMatch(/No trial in progress/i)
      expect(container.textContent).toMatch(/Apply and test on the previous step/i)
    })
    cleanup()
  })

  it('notifies parent when wizard trial ends without confirm', async () => {
    markWizardTrialPending()
    const onTrialRolledBack = vi.fn()
    const onStayOnNetwork = vi.fn()
    let active = true
    getNetworkStatus.mockImplementation(async () => {
      const payload = active
        ? { trial_active: true, trial_ends_at: Math.floor(Date.now() / 1000) + 120 }
        : { trial_active: false }
      if (active) active = false
      return payload
    })
    const { cleanup } = renderTrial({ onTrialRolledBack, onStayOnNetwork })
    await vi.waitFor(() => {
      expect(onTrialRolledBack).toHaveBeenCalled()
      expect(onStayOnNetwork).toHaveBeenCalled()
    }, { timeout: 10000 })
    cleanup()
  })

  it('does not call onConfirmed when status cache still shows trial_active', async () => {
    getNetworkStatus.mockResolvedValue({ trial_active: true, trial_ends_at: Math.floor(Date.now() / 1000) + 120 })
    const onConfirmed = vi.fn()
    const { container, cleanup } = renderTrial({ onConfirmed })
    await vi.waitFor(() => expect(container.textContent).toMatch(/Keep these settings/i))
    const keepBtn = [...container.querySelectorAll('button')].find((b) => /keep these settings/i.test(b.textContent || ''))
    await act(async () => {
      keepBtn?.click()
    })
    await vi.waitFor(() => expect(postNetworkConfirm).toHaveBeenCalled())
    expect(onConfirmed).not.toHaveBeenCalled()
    cleanup()
  })
})
