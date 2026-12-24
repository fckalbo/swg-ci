// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

// W9-4 §4.1: the company sign-in (identity provider broker) settings, superadmin only. The page
// reads /admin/identity/broker (Mongo only), saves, runs the Test, enables only after a passed
// Test for the current settings, and never shows or prefills the client secret.

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const hoisted = vi.hoisted(() => ({ doc: null, calls: [], toasts: [] }))

vi.mock('@/components/ksar/ToastProvider.jsx', () => ({
  useToast: () => (msg) => hoisted.toasts.push(msg),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      hoisted.calls.push(['GET', url])
      return { data: hoisted.doc }
    }),
    put: vi.fn(async (url, body) => {
      hoisted.calls.push(['PUT', url, body])
      return { data: { saved: true, apply: { state: 'applied' } } }
    }),
    post: vi.fn(async (url, body) => {
      hoisted.calls.push(['POST', url, body])
      return { data: { state: 'tested', ok: true } }
    }),
    delete: vi.fn(async (url) => {
      hoisted.calls.push(['DELETE', url])
      return { data: { saved: true } }
    }),
  },
}))

const { CompanySignInPanel } = await import('./CompanySignInPanel.jsx')

const CONFIGURED = {
  sso_enabled: true,
  https_console: true,
  configured: true,
  honesty: 'Company sign-in sends people to your identity provider. It never gives superadmin.',
  alias: 'corp-idp',
  display_name: 'Corp',
  issuer: 'https://idp.example.com/realms/corp',
  authorization_url: 'https://idp.example.com/auth',
  token_url: 'https://idp.example.com/token',
  jwks_url: 'https://idp.example.com/certs',
  client_id: 'amastan',
  client_secret_set: true,
  client_secret_state: 'set',
  client_secret_fingerprint: 'abc123def456',
  redirect_uri: 'https://192.0.2.10:8443/realms/ai-swg/broker/corp-idp/endpoint',
  enabled: false,
  test: { state: 'untested', ok: false, detail: '' },
  apply: { state: 'applied', requested_revision: 3, applied_revision: 3, at: '2026-12-22T10:00:00Z', detail: '' },
}

function setInputValue(el, value) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set
  act(() => {
    setter.call(el, value)
    el.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

async function flush(n = 10) {
  for (let i = 0; i < n; i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0))
    })
  }
}

describe('CompanySignInPanel (W9-4)', () => {
  let host
  let root

  beforeEach(() => {
    hoisted.calls.length = 0
    hoisted.toasts.length = 0
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
  })

  async function render(doc) {
    hoisted.doc = doc
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <CompanySignInPanel />
        </QueryClientProvider>,
      )
    })
    await flush()
  }

  const q = (id) => host.querySelector(`[data-testid="${id}"]`)

  it('reads the settings from the sidecar and never prefills the secret', async () => {
    await render(CONFIGURED)
    expect(hoisted.calls[0]).toEqual(['GET', '/admin/identity/broker'])
    expect(q('broker-alias').value).toBe('corp-idp')
    expect(q('broker-alias').disabled).toBe(true)
    expect(q('broker-issuer').value).toBe(CONFIGURED.issuer)
    expect(q('broker-client-secret').value).toBe('')
    expect(q('broker-client-secret').type).toBe('password')
    expect(host.textContent).toContain(CONFIGURED.redirect_uri)
    expect(host.textContent).toContain('abc123def456')
    expect(host.textContent).toContain(CONFIGURED.honesty)
  })

  it('saves without a secret when the stored one is kept', async () => {
    await render(CONFIGURED)
    setInputValue(q('broker-display-name'), 'Corp SSO')
    await act(async () => {
      q('broker-save').click()
    })
    await flush()
    const put = hoisted.calls.find((c) => c[0] === 'PUT')
    expect(put[1]).toBe('/admin/identity/broker')
    expect(put[2]).toEqual({
      alias: 'corp-idp',
      display_name: 'Corp SSO',
      issuer: CONFIGURED.issuer,
      authorization_url: CONFIGURED.authorization_url,
      token_url: CONFIGURED.token_url,
      jwks_url: CONFIGURED.jwks_url,
      client_id: 'amastan',
    })
  })

  it('a new provider needs the client secret before it can be saved', async () => {
    await render({ sso_enabled: true, https_console: true, configured: false, honesty: 'h' })
    expect(q('broker-alias').disabled).toBe(false)
    expect(q('broker-save').disabled).toBe(true)
    for (const [id, v] of [
      ['broker-alias', 'corp-idp'],
      ['broker-display-name', 'Corp'],
      ['broker-issuer', 'https://idp.example.com/realms/corp'],
      ['broker-authorization-url', 'https://idp.example.com/auth'],
      ['broker-token-url', 'https://idp.example.com/token'],
      ['broker-jwks-url', 'https://idp.example.com/certs'],
      ['broker-client-id', 'amastan'],
    ]) {
      setInputValue(q(id), v)
    }
    expect(q('broker-save').disabled).toBe(true)
    setInputValue(q('broker-client-secret'), 'not-a-real-secret')
    expect(q('broker-save').disabled).toBe(false)
    await act(async () => {
      q('broker-save').click()
    })
    await flush()
    const put = hoisted.calls.find((c) => c[0] === 'PUT')
    expect(put[2].client_secret).toBe('not-a-real-secret')
    expect(q('broker-client-secret').value).toBe('')
  })

  it('enable waits for a passed Test of the current settings', async () => {
    await render(CONFIGURED)
    expect(q('broker-enable').disabled).toBe(true)
    await act(async () => {
      q('broker-test').click()
    })
    await flush()
    expect(hoisted.calls.find((c) => c[0] === 'POST')[1]).toBe('/admin/identity/broker/test')

    act(() => root.unmount())
    root = createRoot(host)
    await render({ ...CONFIGURED, test: { state: 'tested', ok: true, detail: '' } })
    expect(q('broker-enable').disabled).toBe(false)
    await act(async () => {
      q('broker-enable').click()
    })
    await flush()
    expect(hoisted.calls.some((c) => c[0] === 'POST' && c[1] === '/admin/identity/broker/enable')).toBe(true)
  })

  it('shows a failed apply with its detail and offers Apply again', async () => {
    await render({
      ...CONFIGURED,
      enabled: true,
      test: { state: 'tested', ok: true, detail: '' },
      apply: { state: 'failed', requested_revision: 4, applied_revision: 3, detail: 'Keycloak is not answering' },
    })
    expect(host.textContent).toContain('Keycloak is not answering')
    expect(q('broker-disable')).toBeTruthy()
    await act(async () => {
      q('broker-apply').click()
    })
    await flush()
    expect(hoisted.calls.some((c) => c[0] === 'POST' && c[1] === '/admin/identity/broker/apply')).toBe(true)
  })

  it('asks for the secret again when the stored one cannot be read', async () => {
    await render({ ...CONFIGURED, client_secret_set: false, client_secret_state: 'reenter' })
    expect(q('broker-secret-reenter')).toBeTruthy()
  })

  it('states the private-CA obligation: the truststore folder and the restart (R3c, Q4)', async () => {
    for (const doc of [CONFIGURED, { sso_enabled: true, https_console: true, configured: false }]) {
      await render(doc)
      const note = q('broker-private-ca')
      expect(note).toBeTruthy()
      expect(note.textContent).toContain('/var/lib/amastan/keycloak-truststore')
      expect(note.textContent).toMatch(/restart/i)
      expect(note.textContent).toContain('stack-restart')
    }
  })

  it('single sign-on off: no private-CA note (nothing to configure)', async () => {
    await render({ sso_enabled: false, configured: false, detail: 'Single sign-on is off.' })
    expect(q('broker-private-ca')).toBeNull()
  })

  it('single sign-on off: says so and offers no form', async () => {
    await render({ sso_enabled: false, configured: false, detail: 'Single sign-on is off.' })
    expect(q('broker-sso-off')).toBeTruthy()
    expect(q('broker-save')).toBeNull()
  })

  // Ruling W9-4 LITE: Lite is frozen; company sign-in is not available there. One line, no form.
  it('Lite: the one line and nothing else', async () => {
    await render({ lite: true, available: false, configured: false, detail: 'company sign-in is not available on Lite' })
    expect(q('broker-lite')).toBeTruthy()
    expect(q('broker-lite').textContent).toBe('Company sign-in is not available on Lite.')
    expect(host.textContent).toBe('Company sign-in is not available on Lite.')
    for (const id of ['broker-save', 'broker-sso-off', 'broker-private-ca', 'broker-alias', 'broker-client-secret']) {
      expect(q(id)).toBeNull()
    }
    expect(hoisted.calls).toEqual([['GET', '/admin/identity/broker']])
  })

  it('Lite: the line is translated in fr and ar, and the Arabic is not the French', async () => {
    const en = (await import('@/i18n/locales/en-US/people.json')).default
    const fr = (await import('@/i18n/locales/fr-FR/people.json')).default
    const ar = (await import('@/i18n/locales/ar-SA/people.json')).default
    expect(en.broker.liteUnavailable).toBe('Company sign-in is not available on Lite.')
    expect(fr.broker.liteUnavailable).toBeTruthy()
    expect(ar.broker.liteUnavailable).toBeTruthy()
    expect(ar.broker.liteUnavailable).not.toBe(fr.broker.liteUnavailable)
    expect(fr.broker.liteUnavailable).not.toBe(en.broker.liteUnavailable)
  })

  it('a plain-HTTP console blocks changes with a reason', async () => {
    await render({ ...CONFIGURED, https_console: false })
    expect(q('broker-https-needed')).toBeTruthy()
    expect(q('broker-save').disabled).toBe(true)
  })

  it('remove asks first, then deletes', async () => {
    await render(CONFIGURED)
    await act(async () => {
      q('broker-remove').click()
    })
    expect(hoisted.calls.some((c) => c[0] === 'DELETE')).toBe(false)
    const confirm = document.querySelector('[role="alertdialog"] button[data-variant="danger"]')
    expect(confirm).toBeTruthy()
    await act(async () => {
      confirm.click()
    })
    await flush()
    expect(hoisted.calls.some((c) => c[0] === 'DELETE' && c[1] === '/admin/identity/broker')).toBe(true)
  })
})
