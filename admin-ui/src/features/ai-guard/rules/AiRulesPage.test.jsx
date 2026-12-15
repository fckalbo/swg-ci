// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import AiRulesPage from './AiRulesPage.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const m = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn(), post: vi.fn(), patch: vi.fn(), del: vi.fn() }))
let canPolicyEdit = true
vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ canPolicyEdit }) }))
vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (url) => m.get(url).then((data) => ({ data })),
    put: (url, body) => m.put(url, body).then((data) => ({ data })),
    post: (url, body) => m.post(url, body).then((data) => ({ data })),
    patch: (url, body) => m.patch(url, body).then((data) => ({ data })),
    delete: (url, cfg) => m.del(url, cfg).then((data) => ({ data })),
  },
}))

const TYPES = ['card_number', 'bank_account', 'national_id', 'secret_key', 'password', 'business_id', 'classification']
const SURE = ['card_number', 'bank_account', 'national_id', 'secret_key', 'password']
const CLASSES = ['chat', 'api', 'coding', 'mcp']
const NOW = Date.now() / 1000
const rules = (over = {}) => ({
  revision: 7,
  data_types: TYPES,
  classes: CLASSES,
  actions_for: {
    ...Object.fromEntries(SURE.map((t) => [t, ['allow', 'warn', 'block']])),
    business_id: ['allow', 'warn'],
    classification: ['allow', 'warn'],
  },
  builtin: Object.fromEntries(
    CLASSES.map((c) => [c, { ...Object.fromEntries(SURE.map((t) => [t, 'block'])), business_id: 'warn', classification: 'warn' }]),
  ),
  actions: { chat: { card_number: 'warn' } },
  overrides: { claude: { password: 'warn' } },
  keywords: [
    { id: 'kw_00000001', name: 'Synthetic fresh', phrases: ['alpha one', 'beta two'], action: 'warn', state: 'preview',
      created_at: NOW - 20 * 86400, preview_since: NOW - 86400, created_by: 'a', enforced_at: null },
    { id: 'kw_00000002', name: 'Synthetic old', phrases: ['gamma'.repeat(1) + ' x'], action: 'block', state: 'preview',
      created_at: NOW - 9 * 86400, preview_since: NOW - 9 * 86400, created_by: 'a', enforced_at: null },
    { id: 'kw_00000003', name: 'Synthetic live', phrases: ['delta x'], action: 'block', state: 'enforce',
      created_at: NOW - 20 * 86400, created_by: 'a', enforced_at: NOW - 86400 },
  ],
  exceptions: [
    { id: 'ex_00000001', kind: 'user', subject: 'synth.user', reasons: ['card_number', 'password'], expires_at: NOW + 5 * 86400,
      why: 'Synthetic reason', created_at: NOW, created_by: 'admin1', expired: false, not_applied: null },
    { id: 'ex_00000002', kind: 'group', subject: 'guid-1', reasons: ['classification'], expires_at: NOW + 5 * 86400,
      why: 'Group reason', created_at: NOW, created_by: 'admin2', expired: false, not_applied: 'group_gone' },
  ],
  groups_available: true,
  ...over,
})
const PREVIEW = { would_block: 3, would_record: 12, samples: ['masked sample one', 'masked sample two'], capped: false }

function route(data, preview = PREVIEW) {
  m.get.mockImplementation((url) => {
    if (url.endsWith('/rules')) return Promise.resolve(data)
    if (url.includes('/preview')) return Promise.resolve(preview)
    if (url.endsWith('/tools')) return Promise.resolve({ revision: 1, apps: [{ id: 'claude', name: 'Claude', class: 'chat' }] })
    return Promise.reject(new Error(url))
  })
}

function renderPage() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter>
            <AiRulesPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}
const setVal = async (el, value) => {
  await act(async () => {
    const proto = Object.getPrototypeOf(el)
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, value)
    el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }))
  })
}
const btn = (text, root = document) => [...root.querySelectorAll('button')].find((x) => x.textContent.trim() === text)
/** Preview counts / query results: poll (up to ~5 s) — no fixed wall-clock race under contested CPU. */
const waitForText = async (el, text, timeoutMs = 5000) => {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    if (el?.textContent?.includes(text)) return
    if (Date.now() > deadline) throw new Error(`text "${text}" did not appear within ${timeoutMs} ms`)
    await act(async () => { await new Promise((r) => setTimeout(r, 16)) })
  }
}
// Buttons that render only after a query resolves: poll instead of a fixed settle().
const waitForBtn = async (text, root = document, timeoutMs = 5000) => {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    const b = btn(text, root)
    if (b) return b
    if (Date.now() > deadline) throw new Error(`button "${text}" did not appear within ${timeoutMs} ms`)
    await act(async () => { await new Promise((r) => setTimeout(r, 16)) })
  }
}
/** Poll until the rules page has painted its first section (replaces the old fixed 40 ms settle). */
const settle = async (root = document, timeoutMs = 5000) => {
  await waitForText(root.body ?? root, 'What to do with each kind of data', timeoutMs)
}
const click = async (text, root = document) => {
  const b = await waitForBtn(text, root)
  await act(async () => { b.click() })
}
const rowOf = (container, name) => [...container.querySelectorAll('[data-rule]')].find((r) => r.textContent.includes(name))

describe('AiRulesPage', () => {
  beforeEach(() => {
    canPolicyEdit = true
    route(rules())
    m.put.mockResolvedValue({ revision: 8 })
    m.post.mockResolvedValue({ revision: 8 })
    m.patch.mockResolvedValue({ revision: 8 })
    m.del.mockResolvedValue({ revision: 8 })
  })
  afterEach(() => {
    document.body.innerHTML = ''
    vi.clearAllMocks()
  })

  it('waits for a deferred /rules response without a fixed wall-clock race', async () => {
    let resolveRules
    const deferred = new Promise((resolve) => { resolveRules = resolve })
    m.get.mockImplementation((url) => {
      if (url.endsWith('/rules')) return deferred.then((data) => data)
      if (url.includes('/preview')) return Promise.resolve(PREVIEW)
      if (url.endsWith('/tools')) return Promise.resolve({ revision: 1, apps: [{ id: 'claude', name: 'Claude', class: 'chat' }] })
      return Promise.reject(new Error(url))
    })
    const { container, cleanup } = renderPage()
    expect(container.textContent).not.toContain('Synthetic fresh')
    await act(async () => { resolveRules(rules()) })
    await waitForText(container, 'Synthetic fresh', 5000)
    expect(container.textContent).toContain('What to do with each kind of data')
    cleanup()
  })

  it('shows the three sections, the notes and the link to AI tools', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    const text = container.textContent
    expect(text).toContain('What to do with each kind of data')
    expect(text).toContain('Your keyword rules')
    expect(text).toContain('Exceptions')
    expect(text).toContain(
      'A sure match — a number whose check digits and second check pass, or a private key — follows this setting. An unsure match is a warning. In this release warnings are recorded and the prompt goes through, unless the tool\'s Warnings setting is Block. Company registration numbers are recorded, never blocked.',
    )
    expect(text).toContain(
      'Exceptions loosen warnings only: a sure match set to Block is blocked for everyone. They apply only to PCs with the Amastan agent, never to addresses several PCs share.',
    )
    expect(text).toContain('What happens when the AI guard stops is set per tool on the AI tools page')
    expect(container.querySelector('a[href="/ai/tools"]')).toBeTruthy()
    for (const l of ['Card numbers', 'Bank accounts', 'National ID numbers', 'Access keys', 'Passwords', 'Company registration numbers', 'Confidentiality markings'])
      expect(text).toContain(l)
    for (const c of ['Chat app', 'AI API', 'Coding tool', 'MCP server']) expect(text).toContain(c)
    cleanup()
  })

  it('cells offer only the allowed actions and mark built-in values', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    const opts = (label) => [...container.querySelector(`select[aria-label="${label}"]`).options].map((o) => o.value)
    expect(opts('Company registration numbers: Chat app')).toEqual(['allow', 'warn'])
    expect(opts('Card numbers: Chat app')).toEqual(['allow', 'warn', 'block'])
    // chat card_number was overridden to warn (not built-in); api card_number is block = built-in
    const row = (label) => container.querySelector(`select[aria-label="${label}"]`).closest('td')
    expect(row('Card numbers: Chat app').textContent).not.toContain('Built-in')
    expect(row('Card numbers: AI API').textContent).toContain('Built-in')
    cleanup()
  })

  it('changing a cell sends the revision and the sparse actions', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    await setVal(container.querySelector('select[aria-label="Passwords: AI API"]'), 'warn')
    await settle()
    expect(m.put).toHaveBeenCalledWith('/api/v1/ai-guard/rules/actions', {
      revision: 7,
      actions: { chat: { card_number: 'warn' }, api: { password: 'warn' } },
    })
    cleanup()
  })

  it('per-tool overrides expand and name the tool', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('Per-tool overrides')
    expect(container.textContent).toContain('Claude')
    cleanup()
  })

  it('a new rule says it starts in preview and shows preview counts', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    const fresh = rowOf(container, 'Synthetic fresh')
    expect(fresh.textContent).toContain('Preview')
    // m8: in preview since yesterday, so the counts are since then, not over 7 days
    await waitForText(fresh, 'Would have stopped 3 · would have recorded 12 since preview started')
    await waitForText(rowOf(container, 'Synthetic old'),
      'Would have stopped 3 · would have recorded 12 in the last 7 days')
    // row 48: an enforced rule's counts are what it did
    const live = rowOf(container, 'Synthetic live')
    await waitForText(live, 'Stopped 3 · recorded 12 since the rule was enforced')
    expect(live.textContent).not.toContain('Would have')
    await click('New keyword rule')
    expect(document.body.textContent).toContain('New rules start in preview: nothing is stopped until you enforce them.')
    await setVal(document.querySelector('input[aria-label="Rule name"]'), 'Synthetic new')
    await setVal(document.querySelector('textarea'), 'first phrase\nsecond phrase')
    await click('Save rule')
    await settle()
    expect(m.post).toHaveBeenCalledWith('/api/v1/ai-guard/rules/keywords', {
      revision: 7, name: 'Synthetic new', phrases: ['first phrase', 'second phrase'], action: 'warn',
    })
    cleanup()
  })

  it('an invalid phrase list is refused before sending', async () => {
    const { cleanup } = renderPage()
    await settle()
    await click('New keyword rule')
    await setVal(document.querySelector('input[aria-label="Rule name"]'), 'N')
    await setVal(document.querySelector('textarea'), 'a')
    expect(btn('Save rule').disabled).toBe(true)
    expect(document.body.textContent).toContain('Each phrase needs 2 to 64 characters.')
    cleanup()
  })

  it('expanding a rule shows its masked excerpts', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    await click('Show excerpts', rowOf(container, 'Synthetic fresh'))
    await settle()
    expect(container.textContent).toContain('masked sample one')
    cleanup()
  })

  it('capped counts read 10,000+', async () => {
    route(rules(), { ...PREVIEW, would_block: 10000, would_record: 10000, capped: true })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('Would have stopped 10,000+ · would have recorded 10,000+')
    cleanup()
  })

  it('a rule in preview for over 7 days says preview over', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(rowOf(container, 'Synthetic old').textContent).toContain('Preview over: review')
    expect(rowOf(container, 'Synthetic fresh').textContent).not.toContain('Preview over')
    expect(rowOf(container, 'Synthetic live').textContent).toContain('Enforced')
    cleanup()
  })

  it('the exception dialog offers the company phrases as an eighth reason', async () => {
    const { cleanup } = renderPage()
    await settle()
    await click('Add exception')
    expect(document.querySelectorAll('input[type="checkbox"]').length).toBe(8)
    expect(document.body.textContent).toContain('Phrases your company protects')
    cleanup()
  })

  it('enforce asks first and sends state enforce with the revision', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    await click('Enforce', rowOf(container, 'Synthetic fresh'))
    expect(m.patch).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain(
      'Enforce Synthetic fresh? From now on its action applies to every matching prompt.',
    )
    await click('Enforce', document.querySelector('[role="dialog"]'))
    await settle()
    expect(m.patch).toHaveBeenCalledWith('/api/v1/ai-guard/rules/keywords/kw_00000001', { revision: 7, state: 'enforce' })
    cleanup()
  })

  it('server 422 messages are shown in plain words', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    m.patch.mockRejectedValue({ response: { status: 422, data: { detail: { code: 'stricter_action_needs_preview' } } } })
    await click('Enforce', rowOf(container, 'Synthetic fresh'))
    await click('Enforce', document.querySelector('[role="dialog"]'))
    await settle()
    expect(document.body.textContent).toContain(
      'A stricter action goes back to preview first: save it, check the preview results, then enforce.',
    )
    cleanup()
  })

  it('a stale revision reloads and says so', async () => {
    m.patch.mockRejectedValue({ response: { status: 409, data: { detail: { code: 'stale_revision' } } } })
    const { container, cleanup } = renderPage()
    await settle()
    const before = m.get.mock.calls.filter(([u]) => u.endsWith('/rules')).length
    await click('Enforce', rowOf(container, 'Synthetic fresh'))
    await click('Enforce', document.querySelector('[role="dialog"]'))
    await settle()
    expect(m.get.mock.calls.filter(([u]) => u.endsWith('/rules')).length).toBe(before + 1)
    expect(document.body.textContent).toContain('Someone else changed the AI settings. The page now shows the latest version.')
    cleanup()
  })

  it('delete asks first', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    await click('Delete', rowOf(container, 'Synthetic fresh'))
    expect(m.del).not.toHaveBeenCalled()
    await click('Delete', document.querySelector('[role="dialog"]'))
    await settle()
    expect(m.del).toHaveBeenCalledWith('/api/v1/ai-guard/rules/keywords/kw_00000001', { params: { revision: 7 } })
    cleanup()
  })

  it('group exceptions are disabled without directory groups', async () => {
    route(rules({ groups_available: false }))
    const { cleanup } = renderPage()
    await settle()
    await click('Add exception')
    const group = [...document.querySelectorAll('option')].find((o) => o.value === 'group')
    expect(group.disabled).toBe(true)
    expect(document.body.textContent).toContain('Needs directory sync with groups')
    cleanup()
  })

  it('the user kind shows the known-limit hint', async () => {
    const { cleanup } = renderPage()
    await settle()
    await click('Add exception')
    expect(document.body.textContent).toContain(
      'A user exception trusts the user name the PC reports. For a tighter scope, use a PC exception.',
    )
    cleanup()
  })

  it('an exception needs a reason and days within 1 to 90', async () => {
    const { cleanup } = renderPage()
    await settle()
    await click('Add exception')
    await setVal(document.querySelector('input[aria-label="User name"]'), 'synth.user')
    await act(async () => { document.querySelector('input[type="checkbox"]').click() })
    expect(btn('Add').disabled).toBe(true) // no reason
    await setVal(document.querySelector('textarea[aria-label="Reason"]'), 'because')
    expect(btn('Add').disabled).toBe(false)
    await setVal(document.querySelector('input[aria-label="Days"]'), '91')
    expect(btn('Add').disabled).toBe(true)
    expect(document.body.textContent).toContain('Days must be from 1 to 90.')
    await setVal(document.querySelector('input[aria-label="Days"]'), '30')
    await click('Add')
    await settle()
    expect(m.post).toHaveBeenCalledWith('/api/v1/ai-guard/rules/exceptions', {
      revision: 7, kind: 'user', subject: 'synth.user', reasons: ['card_number'], days: 30, why: 'because',
    })
    cleanup()
  })

  it('a dropped group exception says it is not applied, with the reason', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('Not applied: the group no longer exists')
    expect(container.textContent).toContain('Synthetic reason')
    expect(container.textContent).toContain('admin1')
    cleanup()
  })

  it('exception API errors are shown in plain words', async () => {
    m.post.mockRejectedValue({ response: { status: 503, data: { detail: { code: 'directory_unreadable' } } } })
    const { cleanup } = renderPage()
    await settle()
    await click('Add exception')
    await setVal(document.querySelector('select[aria-label="Kind"]'), 'group')
    await setVal(document.querySelector('input[aria-label="Group ID"]'), 'g1')
    await act(async () => { document.querySelector('input[type="checkbox"]').click() })
    await setVal(document.querySelector('textarea[aria-label="Reason"]'), 'because')
    await click('Add')
    await settle()
    expect(document.body.textContent).toContain('The directory cannot be read right now.')
    cleanup()
  })

  it('a read-only role sees no controls', async () => {
    canPolicyEdit = false
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.querySelectorAll('select, textarea, input').length).toBe(0)
    for (const label of ['Enforce', 'Edit', 'Delete', 'New keyword rule', 'Add exception']) expect(btn(label)).toBeUndefined()
    expect(container.textContent).toContain('Synthetic fresh')
    cleanup()
  })
})
