// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ConnectionStatusAside from './ConnectionStatusAside.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

vi.mock('@/shared/lib/adminApi.js', () => ({
  getLdapFederation: vi.fn(async () => {
    const err = new Error('Insufficient permissions')
    err.response = { status: 403 }
    throw err
  }),
  getDirectorySyncStatus: vi.fn(async () => {
    const err = new Error('Insufficient permissions')
    err.response = { status: 403 }
    throw err
  }),
}))

async function renderAside() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <ConnectionStatusAside />
      </QueryClientProvider>,
    )
  })
  await act(async () => {
    await new Promise((r) => setTimeout(r, 30))
  })
  return {
    container,
    cleanup: () => {
      root.unmount()
      container.remove()
    },
  }
}

describe('Directory status P-x', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('says Not visible to your role when the status call was refused, never Never', async () => {
    const { container, cleanup } = await renderAside()
    const text = container.textContent || ''
    expect(text).toMatch(/Not visible to your role/i)
    expect(text).not.toMatch(/Last sync:\s*Never/i)
    expect(text.toLowerCase()).not.toMatch(/\bnever\b/)
    cleanup()
  })
})
