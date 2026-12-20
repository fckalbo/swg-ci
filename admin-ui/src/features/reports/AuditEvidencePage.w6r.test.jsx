// @vitest-environment happy-dom
/**
 * W6-R round 4 (grok review P3, CTO verified): the auditor surfaces use the same status-aware rule as
 * Admin Changes (auditVerify.js). Only an intact or empty trail is OK; unsigned and key_missing never
 * read "Intact" / "Audit chain intact", even when an older sidecar answered ok: true. The verify
 * messages (issues with reason "message") are shown in plain text on Audit evidence.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { auditVerifyOk, summariseAuditVerify } from '@/features/audit/auditVerify.js'
import { formatTileValue } from '@/features/role-views/formatTileValue.js'
import AuditEvidencePage from './AuditEvidencePage.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const { get } = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/shared/lib/api.js', () => ({ api: { get: (...a) => get(...a), post: vi.fn() } }))
vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ isAdmin: false }) }))
vi.mock('@/components/ksar/ToastProvider.jsx', () => ({ useToast: () => () => {} }))

const MSG =
  'Rows 1 to 3 are not signed: the appliance has no usable signing key. Restart the appliance: on start it adds a missing signing key.'

const NOT_OK = [
  ['unsigned, ok: true from an older sidecar', { ok: true, status: 'unsigned', issues: [] }],
  ['key_missing, ok: true from an older sidecar', { ok: true, status: 'key_missing', issues: [] }],
  ['unsigned only in the _status issue', { ok: true, issues: [{ reason: '_status', status: 'unsigned' }] }],
  ['key_missing only in the _status issue', { ok: true, issues: [{ reason: '_status', status: 'key_missing' }] }],
  ['tampered', { ok: false, status: 'tampered', issues: [] }],
]
const OK = [
  ['intact', { ok: true, status: 'intact', issues: [] }],
  ['empty', { ok: true, status: 'empty', issues: [] }],
]

describe('auditVerifyOk: one status-aware rule', () => {
  it.each(NOT_OK)('%s is not OK', (_name, data) => {
    expect(auditVerifyOk(data)).toBe(false)
    expect(summariseAuditVerify(data).ok).toBe(false)
  })
  it.each(OK)('%s is OK', (_name, data) => {
    expect(auditVerifyOk(data)).toBe(true)
    expect(summariseAuditVerify(data).ok).toBe(true)
  })
  it('nothing, or an ok: false intact, is not OK', () => {
    expect(auditVerifyOk(null)).toBe(false)
    expect(auditVerifyOk({})).toBe(false)
    expect(auditVerifyOk({ ok: false, status: 'intact' })).toBe(false)
  })
})

describe('auditor.evidence tile', () => {
  const t = (key) => key
  it.each(NOT_OK)('%s reads "Audit chain problem", never "intact"', (_name, data) => {
    expect(formatTileValue('auditor.evidence', data, t)).toBe('tileValue.auditBroken')
  })
  it.each(OK)('%s reads "Audit chain intact"', (_name, data) => {
    expect(formatTileValue('auditor.evidence', data, t)).toBe('tileValue.auditOk')
  })
  it('stays empty without an ok flag', () => {
    expect(formatTileValue('auditor.evidence', { issues: [] }, t)).toBeNull()
  })
})

let verify = null
let cleanup = () => {}

beforeEach(() => {
  get.mockReset()
  get.mockImplementation(async (url) => {
    if (url === '/api/v1/audit/bundle/status') return { data: { ff_audit_bundle_enabled: true } }
    if (url === '/api/v1/audit/bundle/preview') return { data: { preview: {} } }
    if (url === '/admin/audit/verify') return { data: verify }
    throw new Error(`unexpected GET ${url}`)
  })
})

afterEach(() => {
  cleanup()
  document.body.innerHTML = ''
})

async function renderChain() {
  await act(async () => {
    await i18n.changeLanguage('en-US')
  })
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <AuditEvidencePage />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  cleanup = () => act(() => root.unmount())
  const t = i18n.getFixedT('en-US', 'reports')
  const done = () =>
    container.textContent.includes(t('auditEvidence.chainBroken')) ||
    container.textContent.includes(t('auditEvidence.chainIntact', { count: '—' }).split('—')[0].trim())
  for (let i = 0; i < 100 && !done(); i += 1) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20))
    })
  }
  return { text: container.textContent, items: [...container.querySelectorAll('li')].map((li) => li.textContent), t }
}

describe('Audit evidence chain card', () => {
  it.each(NOT_OK)('%s: "Chain check reported problems", never "Intact"', async (_name, data) => {
    verify = { ...data, issues: [...data.issues, { reason: 'message', text: MSG }] }
    const { text, items, t } = await renderChain()
    expect(text).toContain(t('auditEvidence.chainBroken'))
    expect(text).not.toMatch(/Intact —/)
    expect(items).toContain(MSG)
    expect(items.every((li) => li.trim().length > 0)).toBe(true)
  })

  it('an intact trail still reads "Intact"', async () => {
    verify = { ok: true, status: 'intact', issues: [], entry_count: 5 }
    const { text, t } = await renderChain()
    expect(text).toContain(t('auditEvidence.chainIntact', { count: 5 }))
    expect(text).not.toContain(t('auditEvidence.chainBroken'))
  })
})
