// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { FlagDrawer } from './FlagDrawer.jsx'
import { dlpKeepsEvidence } from '@/app/editionModules.js'

const edition = vi.hoisted(() => ({ current: null }))
const t = i18n.getFixedT('en-US', 'dataleaks')
const LINE = 'Detect and alert only: this edition does not keep a copy of the leaked content.'

vi.mock('@/app/EditionContext.jsx', () => ({ useEdition: () => edition.current }))
vi.mock('@/components/ksar/ToastProvider.jsx', async (importOriginal) => ({
  ...(await importOriginal()),
  useToast: () => vi.fn(),
}))

/** A violation row that claims evidence exists: the drawer must still not offer it on D4 editions. */
const ROW = {
  timestamp: new Date().toISOString(),
  user_id: 'alex',
  device_id: 'pc-1',
  dest_host: 'example.com',
  evidence_uri: 's3://swg-dlp-evidence/abc',
  evidence_status: 'available',
  case: { case_status: 'open' },
}

function renderDrawer() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  act(() => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <FlagDrawer row={ROW} open onClose={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  return () => root.unmount()
}

describe('DLP evidence by edition (D4)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    edition.current = null
  })

  it('only an explicit dlp_evidence false turns evidence off', () => {
    expect(dlpKeepsEvidence(null)).toBe(true)
    expect(dlpKeepsEvidence({ edition: 'community' })).toBe(true)
    expect(dlpKeepsEvidence({ dlp_evidence: true })).toBe(true)
    expect(dlpKeepsEvidence({ dlp_evidence: false })).toBe(false)
  })

  it('dlp_evidence false: the drawer shows the plain line and no evidence control', () => {
    edition.current = { ready: true, data: { edition: 'community', dlp_evidence: false }, isModuleOn: () => true }
    const cleanup = renderDrawer()
    expect(document.body.textContent).toContain(LINE)
    expect(document.body.textContent).not.toContain(t('evidenceAvailable'))
    expect(document.body.querySelector('a[href*="evidence"]')).toBeNull()
    cleanup()
  })

  it('dlp_evidence true: the drawer keeps the evidence status', () => {
    edition.current = { ready: true, data: { edition: 'other', dlp_evidence: true }, isModuleOn: () => true }
    const cleanup = renderDrawer()
    expect(document.body.textContent).toContain(t('evidenceAvailable'))
    expect(document.body.textContent).not.toContain(LINE)
    cleanup()
  })
})
