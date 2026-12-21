import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'

/**
 * Test-only helper (happy-dom): mount a node for real inside a router and a fresh query client.
 * Returns the host element, the query client and an unmount function.
 *
 * @param {import('react').ReactNode} node
 * @param {{ client?: QueryClient, path?: string }} [opts]
 */
export async function mountForTest(node, opts = {}) {
  const client =
    opts.client ?? new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  const host = document.createElement('div')
  document.body.appendChild(host)
  const root = createRoot(host)
  await act(async () => {
    root.render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[opts.path ?? '/']}>{node}</MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return {
    host,
    client,
    async rerender(next) {
      await act(async () => {
        root.render(
          <QueryClientProvider client={client}>
            <MemoryRouter initialEntries={[opts.path ?? '/']}>{next}</MemoryRouter>
          </QueryClientProvider>,
        )
      })
    },
    async unmount() {
      await act(async () => root.unmount())
      host.remove()
    },
  }
}

/** Fire a key on an element inside act(). */
export async function pressKey(el, key, extra = {}) {
  await act(async () => {
    el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...extra }))
  })
}

/** Click inside act(). */
export async function click(el) {
  await act(async () => {
    el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }))
  })
}

/** Set an input / textarea value the way React notices it. */
export async function typeInto(el, value) {
  const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
  const setter = Object.getOwnPropertyDescriptor(proto, 'value').set
  await act(async () => {
    setter.call(el, value)
    el.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

/** Let pending promises (queries, mutations) settle. */
export async function settle(times = 3) {
  for (let i = 0; i < times; i++) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
}

/** Buttons whose accessible text (aria-label or text) matches. */
export function buttonsNamed(host, re) {
  return [...host.querySelectorAll('button')].filter((b) => re.test(b.getAttribute('aria-label') || b.textContent || ''))
}
