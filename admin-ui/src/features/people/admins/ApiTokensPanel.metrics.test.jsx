// @vitest-environment happy-dom
// W9-2 §1 (console): a "Metrics for your monitoring" token has no role and a privacy profile; after
// create, the copy-once dialog shows the /federate address on :8443 and a scrape job.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({ user: { username: 'root', roles: ['superadmin'], method: 'local' }, isSuperadmin: true }),
}))
vi.mock('@/components/ksar/ToastProvider.jsx', () => ({ useToast: () => () => {} }))

const api = vi.hoisted(() => ({
  created: [],
  listApiTokens: vi.fn(async () => ({
    tokens: [
      { token_id: 'a1', name: 'ci', role: 'auditor', scope: 'console', prefix: 'abcd1234' },
      { token_id: 'b2', name: 'corp-prom', role: null, scope: 'metrics_read', privacy_profile: 'blocks_incidents', prefix: 'efgh5678' },
    ],
  })),
}))
vi.mock('../lib/adminAccountsApi.js', () => ({
  listApiTokens: api.listApiTokens,
  revokeApiToken: vi.fn(),
  createApiToken: vi.fn(async (body) => {
    api.created.push(body)
    return { token: 'amst_canary-not-real', token_id: 'c3', scope: body.scope || 'console' }
  }),
}))

const { ApiTokensPanel, federateUrl, sampleScrapeJob } = await import('./ApiTokensPanel.jsx')

const flush = async () => {
  for (let i = 0; i < 5; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
}

function setValue(el, value) {
  const proto = el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype
  Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, value)
  el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }))
}

describe('ApiTokensPanel metrics tokens (W9-2)', () => {
  let host
  let root

  beforeEach(() => {
    api.created.length = 0
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    document.body.querySelectorAll('[role="dialog"],[role="alertdialog"]').forEach((el) => el.remove())
  })

  it('builds the :8443 federate address and scrape job, never :9090', () => {
    expect(federateUrl('192.0.2.11')).toBe('https://192.0.2.11:8443/federate')
    expect(federateUrl('2001:db8::11')).toBe('https://[2001:db8::11]:8443/federate')
    const job = sampleScrapeJob('corp', 'swg.example.test')
    expect(job).toContain('targets: ["swg.example.test:8443"]')
    expect(job).toContain('honor_labels: true')
    expect(job).toContain('credentials_file:')
    expect(job).not.toMatch(/9090|amst_/)
  })

  it('lists the use of each token and creates a metrics token without a role', async () => {
    window.happyDOM.setURL('https://swg.example.test:8443/people/admins')
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <ApiTokensPanel />
        </QueryClientProvider>,
      )
    })
    await flush()
    expect(host.textContent).toContain('Metrics (blocks and incidents)')
    expect(host.textContent).toContain('Console automation')

    const createBtn = [...host.querySelectorAll('button')].find((b) => b.textContent === 'Create token')
    await act(async () => createBtn.click())
    await flush()
    const purpose = document.body.querySelector('[data-testid="api-token-purpose"]')
    await act(async () => setValue(purpose, 'metrics'))
    await act(async () => setValue(document.body.querySelector('#tok-name'), 'corp-prom'))
    expect(document.body.querySelector('[data-testid="api-token-profile"]')).toBeTruthy()
    const confirm = [...document.body.querySelectorAll('button')].filter((b) => b.textContent === 'Create token').pop()
    await act(async () => confirm.click())
    await flush()
    expect(api.created).toEqual([
      { name: 'corp-prom', scope: 'metrics_read', privacy_profile: 'operations', expires_in_days: 90 },
    ])
    const howto = document.body.querySelector('[data-testid="metrics-token-howto"]')
    expect(howto, 'no federate how-to after create').toBeTruthy()
    expect(howto.textContent).toContain(':8443/federate')
    // R5 item 9 (Q8): pull keeps the instance label as a container name.
    expect(howto.textContent).toContain('instance')
    expect(document.body.querySelector('[data-testid="metrics-pull-needs-https"]')).toBeNull()
  })

  it('on an http console says pull needs the HTTPS console, or use push (R5 item 5, §2.3)', async () => {
    window.happyDOM.setURL('http://swg.example.test:8080/people/admins')
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <ApiTokensPanel />
        </QueryClientProvider>,
      )
    })
    await flush()
    const createBtn = [...host.querySelectorAll('button')].find((b) => b.textContent === 'Create token')
    await act(async () => createBtn.click())
    await flush()
    await act(async () => setValue(document.body.querySelector('[data-testid="api-token-purpose"]'), 'metrics'))
    await act(async () => setValue(document.body.querySelector('#tok-name'), 'corp-prom'))
    const confirm = [...document.body.querySelectorAll('button')].filter((b) => b.textContent === 'Create token').pop()
    await act(async () => confirm.click())
    await flush()
    expect(api.created).toHaveLength(1)
    const note = document.body.querySelector('[data-testid="metrics-pull-needs-https"]')
    expect(note, 'http console: no pull note').toBeTruthy()
    expect(note.textContent).toContain('Pull needs the HTTPS console')
    expect(note.textContent).toContain('push')
    const howto = document.body.querySelector('[data-testid="metrics-token-howto"]')
    expect(howto?.textContent || '').not.toContain('/federate')
  })
})
