// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { editionModuleCheck, editionModuleState } from './editionModules.js'
import { advancedRoutes } from './routes/advanced.jsx'
import { aiRoutes } from './routes/ai.jsx'
import { appsRoutes } from './routes/apps.jsx'
import { dataleakRoutes } from './routes/dataleaks.jsx'
import { investigateRoutes } from './routes/investigate.jsx'
import { protectRoutes } from './routes/protect.jsx'
import { reportsRoutes } from './routes/reports.jsx'
import { systemRoutes } from './routes/system.jsx'
import AboutEditionPage from '@/features/edition/AboutEditionPage.jsx'

const edition = vi.hoisted(() => ({ current: null }))

vi.mock('./routes/lazy.jsx', () => ({
  lazyPage: () =>
    function RoutePageStub() {
      return <div data-testid="route-page" />
    },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    hydrated: true,
    isAdmin: true,
    isSuperadmin: true,
    canAuditRead: true,
    canPolicyEdit: true,
  }),
}))

vi.mock('@/app/EditionContext.jsx', () => ({
  useEdition: () => edition.current,
}))

const OFF = { 'ai-edge': false, filescan: false, dlp: false, casb: false, mail: false, dns: false, ztna: false, onestory: false }
const LITE = { edition: 'lite', name: 'Amastan Lite', max_users: 25, modules: { core: true, rbi: true, ...OFF } }
const COMMUNITY = {
  edition: 'community',
  name: 'Amastan Community',
  max_users: 25,
  modules: { ...LITE.modules, 'ai-edge': true, filescan: true, dlp: true, casb: true, mail: true, onestory: true },
}

function useEditionData(data, ready = true) {
  edition.current = {
    ready,
    data,
    isError: false,
    isModuleOn: editionModuleCheck(data),
    moduleState: editionModuleState(data),
  }
}

async function render(node) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(node)
  })
  const snapshot = {
    text: container.textContent || '',
    page: Boolean(container.querySelector('[data-testid="route-page"]')),
    notIncluded: Boolean(container.querySelector('[data-testid="not-in-edition"]')),
    moduleOff: Boolean(container.querySelector('[data-testid="module-off"]')),
    aboutHref: container.querySelector('a[href="/about-edition"]') ? '/about-edition' : '',
    container,
  }
  root.unmount()
  document.body.removeChild(container)
  return snapshot
}

function visit(path) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        {protectRoutes}
        {appsRoutes}
        {investigateRoutes}
        {dataleakRoutes}
        {reportsRoutes}
        {systemRoutes}
        {advancedRoutes}
        {aiRoutes}
        <Route path="*" element={<div data-testid="not-found" />} />
      </Routes>
    </MemoryRouter>,
  )
}

const HIDDEN_ON_LITE = [
  '/email-links',
  '/protect/file-scanning',
  '/protect/dns-blocking',
  '/apps/internal',
  '/apps/cloud',
  '/apps/cloud-rules',
  '/apps/who-can-reach-what',
  '/investigate/unapproved-apps',
  '/data-leaks',
  '/cases',
  '/cases/abc',
  '/reports/case-webhooks',
  '/advanced/packs',
  '/advanced/sites',
  '/advanced/honesty',
]

describe('hidden edition routes', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    edition.current = null
  })

  it.each(HIDDEN_ON_LITE)('Lite: %s shows "Not included in this edition"', async (path) => {
    useEditionData(LITE)
    const out = await visit(path)
    expect(out.notIncluded).toBe(true)
    expect(out.page).toBe(false)
    expect(out.text).toContain('Not included in this edition')
    expect(out.text).not.toContain('not-found')
    expect(out.aboutHref).toBe('/about-edition')
  })

  it.each(['/rules', '/categories', '/protect/phishing', '/investigate/safe-browser', '/about-edition'])(
    'Lite: core page %s still opens',
    async (path) => {
      useEditionData(LITE)
      const out = await visit(path)
      expect(out.page).toBe(true)
      expect(out.notIncluded).toBe(false)
    },
  )

  it.each(['/data-leaks', '/email-links', '/apps/cloud', '/cases', '/reports/case-webhooks'])(
    'Community: %s opens',
    async (path) => {
      useEditionData(COMMUNITY)
      const out = await visit(path)
      expect(out.page).toBe(true)
      expect(out.notIncluded).toBe(false)
    },
  )

  it('Community still hides DNS blocking and internal apps', async () => {
    useEditionData(COMMUNITY)
    expect((await visit('/protect/dns-blocking')).notIncluded).toBe(true)
    expect((await visit('/apps/internal')).notIncluded).toBe(true)
  })

  it('does not flash a hidden page before the edition answer', async () => {
    useEditionData(null, false)
    const out = await visit('/data-leaks')
    expect(out.page).toBe(false)
    expect(out.notIncluded).toBe(false)
  })

  it('fails open when the edition call failed', async () => {
    edition.current = {
      ready: true,
      data: null,
      isError: true,
      isModuleOn: editionModuleCheck(null),
      moduleState: editionModuleState(null),
    }
    const out = await visit('/data-leaks')
    expect(out.page).toBe(true)
  })
})

describe('AI section gating', () => {
  const LITE_AI = { ...LITE, modules: { ...LITE.modules, ai_guard: false }, modules_available: { ai_guard: false } }
  const COMMUNITY_OFF = { ...COMMUNITY, modules: { ...COMMUNITY.modules, ai_guard: false }, modules_available: { ai_guard: true } }
  const COMMUNITY_ON = { ...COMMUNITY, modules: { ...COMMUNITY.modules, ai_guard: true }, modules_available: { ai_guard: true } }
  const PATHS = ['/ai/tools', '/ai/rules', '/ai/proof']

  afterEach(() => {
    document.body.innerHTML = ''
    edition.current = null
  })

  it('an off module route shows how to turn it on', async () => {
    useEditionData(COMMUNITY_OFF)
    for (const path of PATHS) {
      const out = await visit(path)
      expect(out.moduleOff).toBe(true)
      expect(out.page).toBe(false)
      expect(out.notIncluded).toBe(false)
      expect(out.text).toContain('The AI guard is off')
      expect(out.text).toContain('menu 5')
      expect(out.text).toContain('console screen (not SSH)')
    }
  })

  it('an absent module route shows not included', async () => {
    useEditionData(LITE_AI)
    for (const path of PATHS) {
      const out = await visit(path)
      expect(out.notIncluded).toBe(true)
      expect(out.moduleOff).toBe(false)
      expect(out.page).toBe(false)
    }
  })

  it('Community with the module on opens the pages', async () => {
    useEditionData(COMMUNITY_ON)
    for (const path of PATHS) {
      const out = await visit(path)
      expect(out.page).toBe(true)
      expect(out.notIncluded).toBe(false)
      expect(out.moduleOff).toBe(false)
    }
  })
})

describe('editionModuleState', () => {
  it('ai_guard on Lite is absent', () =>
    expect(editionModuleState({ edition: 'lite', modules: { ai_guard: false }, modules_available: { ai_guard: false } })('ai_guard')).toBe('absent'))
  it('ai_guard on Community with the module off is off', () =>
    expect(editionModuleState({ edition: 'community', modules: { ai_guard: false }, modules_available: { ai_guard: true } })('ai_guard')).toBe('off'))
  it('ai_guard on Community with the module on is on', () =>
    expect(editionModuleState({ edition: 'community', modules: { ai_guard: true }, modules_available: { ai_guard: true } })('ai_guard')).toBe('on'))
  it("other modules keep today's rule", () =>
    expect(editionModuleState({ edition: 'community', modules: { dlp: false }, modules_available: { ai_guard: true } })('dlp')).toBe('absent'))
  it('no answer shows everything', () => expect(editionModuleState(null)('ai_guard')).toBe('on'))
})

describe('About this edition', () => {
  afterEach(() => {
    edition.current = null
  })

  it('Lite: name, user limit, modules on, and what Community adds', async () => {
    useEditionData(LITE)
    const out = await render(
      <MemoryRouter>
        <AboutEditionPage />
      </MemoryRouter>,
    )
    expect(out.text).toContain('About this edition')
    expect(out.text).toContain('Amastan Lite')
    expect(out.text).toContain('25')
    expect(out.text).toContain('Safe browser (remote browsing)')
    expect(out.text).toContain('What Community adds')
    expect(out.text).toContain('Data leak detection: detect and alert, it does not block')
    expect(out.text).toContain('Cloud apps and Shadow IT')
  })

  it('Community: no "what Community adds" list', async () => {
    useEditionData(COMMUNITY)
    const out = await render(
      <MemoryRouter>
        <AboutEditionPage />
      </MemoryRouter>,
    )
    expect(out.text).toContain('Amastan Community')
    expect(out.text).toContain('AI site classification')
    expect(out.text).not.toContain('What Community adds')
  })

  it('Community without an evidence store: DLP says detect and alert only (D4)', async () => {
    useEditionData({ ...COMMUNITY, dlp_evidence: false })
    const out = await render(
      <MemoryRouter>
        <AboutEditionPage />
      </MemoryRouter>,
    )
    expect(out.text).toContain('Detect and alert only: this edition does not keep a copy of the leaked content.')
    useEditionData({ ...COMMUNITY, dlp_evidence: true })
    const withStore = await render(
      <MemoryRouter>
        <AboutEditionPage />
      </MemoryRouter>,
    )
    expect(withStore.text).not.toContain('Detect and alert only')
  })
})
