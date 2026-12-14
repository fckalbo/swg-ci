// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import ShellSearch from './ShellSearch.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const h = vi.hoisted(() => ({
  get: vi.fn(),
  navigate: vi.fn(),
}))

vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual('react-router-dom')
  return {
    ...actual,
    useNavigate: () => h.navigate,
  }
})

vi.mock('@/shared/lib/api.js', () => ({
  api: { get: (...args) => h.get(...args) },
}))

async function renderSearch() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ShellSearch />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return {
    container,
    input: container.querySelector('#ksar-search'),
    cleanup: () => {
      root.unmount()
      container.remove()
    },
  }
}

describe('ShellSearch P-h', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    h.get.mockReset()
    h.navigate.mockReset()
  })

  it('leaves Searching… within 3s and shows No results when the API returns empty', async () => {
    h.get.mockImplementation(
      () =>
        new Promise((resolve) => {
          setTimeout(() => resolve({ data: { groups: [] } }), 50)
        }),
    )
    const { container, input, cleanup } = await renderSearch()
    await act(async () => {
      input.focus()
      input.value = 'zzznothing'
      input.dispatchEvent(new Event('input', { bubbles: true }))
      input.dispatchEvent(new Event('change', { bubbles: true }))
    })
    // Force controlled onChange path
    await act(async () => {
      const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')
      native.set.call(input, 'zzznothing')
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 100))
    })
    const text = container.textContent || ''
    expect(text).not.toMatch(/Searching/i)
    expect(text).toMatch(/No results/i)
    cleanup()
  })

  it('Enter opens the first result', async () => {
    h.get.mockResolvedValue({
      data: {
        groups: [{ id: 'pages', label: 'Pages', items: [{ href: '/rules', label: 'Rules' }] }],
      },
    })
    const { input, cleanup } = await renderSearch()
    await act(async () => {
      const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')
      native.set.call(input, 'rules')
      input.dispatchEvent(new Event('input', { bubbles: true }))
      input.dispatchEvent(new Event('change', { bubbles: true }))
      input.focus()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20))
    })
    await act(async () => {
      input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
    })
    expect(h.navigate).toHaveBeenCalledWith('/rules')
    cleanup()
  })
})
