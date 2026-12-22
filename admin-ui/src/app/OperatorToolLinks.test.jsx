// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import OperatorToolLinks from './OperatorToolLinks.jsx'

const edition = vi.hoisted(() => ({ current: null }))
const auth = vi.hoisted(() => ({ current: { user: { roles: ['admin'] } } }))

vi.mock('@/app/EditionContext.jsx', () => ({ useEdition: () => edition.current }))
vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => auth.current }))
vi.mock('@/shared/lib/adminApi.js', () => ({ getNetworkDesired: () => Promise.resolve(null) }))

function renderLinks() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <OperatorToolLinks />
      </QueryClientProvider>,
    )
  })
  const hrefs = [...container.querySelectorAll('a')].map((a) => a.getAttribute('href'))
  act(() => root.unmount())
  return hrefs
}

const hasPrometheus = (hrefs) => hrefs.some((h) => /:9090$/.test(h || ''))

describe('OperatorToolLinks Prometheus link follows the layout (F-060)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    edition.current = null
    auth.current = { user: { roles: ['admin'] } }
  })

  it('hides Prometheus on the HA layout (loopback only, W9-2 R1)', () => {
    edition.current = { ready: true, data: { edition: 'other', layout: 'ha' } }
    const hrefs = renderLinks()
    expect(hasPrometheus(hrefs)).toBe(false)
    expect(hrefs).toContain('/grafana/')
  })

  it.each(['lite', 'standard'])('hides Prometheus on %s (not the HA layout)', (layout) => {
    edition.current = { ready: true, data: { edition: 'community', layout } }
    const hrefs = renderLinks()
    expect(hasPrometheus(hrefs)).toBe(false)
    expect(hrefs).toContain('/grafana/')
  })

  it('hides Prometheus while the edition is unknown', () => {
    edition.current = { ready: false, data: null }
    expect(hasPrometheus(renderLinks())).toBe(false)
  })
})

describe('OperatorToolLinks Grafana link is admin and superadmin only (W1-C fix round 2)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    edition.current = null
    auth.current = { user: { roles: ['admin'] } }
  })

  it.each([['admin'], ['superadmin']])('shows Grafana for %s', (role) => {
    edition.current = { ready: true, data: { layout: 'ha' } }
    auth.current = { user: { roles: [role] } }
    expect(renderLinks()).toContain('/grafana/')
  })

  it.each([[['auditor']], [['policy_editor']], [['auditor', 'policy_editor']], [[]]])(
    'hides Grafana for roles %j',
    (roles) => {
      edition.current = { ready: true, data: { layout: 'ha' } }
      auth.current = { user: { roles } }
      expect(renderLinks()).not.toContain('/grafana/')
    },
  )

  it('hides Grafana when no user is known', () => {
    edition.current = { ready: true, data: { layout: 'ha' } }
    auth.current = { user: null }
    expect(renderLinks()).not.toContain('/grafana/')
  })
})
