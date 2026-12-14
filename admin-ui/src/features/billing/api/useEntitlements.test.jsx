// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, useEffect } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useEntitlements } from './useEntitlements.js'

const { apiGet } = vi.hoisted(() => ({
  apiGet: vi.fn(),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ canAuditRead: true, isAdmin: true, canPolicyEdit: true }),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: { get: (...args) => apiGet(...args) },
}))

function readHook() {
  /** @type {ReturnType<typeof useEntitlements> | null} */
  let latest = null
  function Probe() {
    const value = useEntitlements()
    useEffect(() => {
      latest = value
    })
    return null
  }
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <Probe />
      </QueryClientProvider>,
    )
  })
  return {
    get: () => latest,
    cleanup: () => {
      root.unmount()
      container.remove()
    },
  }
}

describe('useEntitlements category_blocking (matches guard.feature_entitled)', () => {
  beforeEach(() => {
    apiGet.mockReset()
  })

  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('keeps categories on when there is no signed licence (Community Lite / Standard)', async () => {
    apiGet.mockResolvedValue({ data: { status: 'MISSING', enabled_features: [] } })
    const probe = readHook()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20))
    })
    expect(probe.get()?.isCategoryBlockingEnabled).toBe(true)
    probe.cleanup()
  })

  it('turns categories off only when an active signed licence leaves category_blocking out', async () => {
    apiGet.mockResolvedValue({
      data: { status: 'ACTIVE', enabled_features: ['shadow_it_analytics'] },
    })
    const probe = readHook()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20))
    })
    expect(probe.get()?.isCategoryBlockingEnabled).toBe(false)
    probe.cleanup()
  })

  it('keeps categories on when an active licence includes category_blocking', async () => {
    apiGet.mockResolvedValue({
      data: { status: 'ACTIVE', enabled_features: ['category_blocking'] },
    })
    const probe = readHook()
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20))
    })
    expect(probe.get()?.isCategoryBlockingEnabled).toBe(true)
    probe.cleanup()
  })
})
