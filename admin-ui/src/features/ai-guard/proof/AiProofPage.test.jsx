// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { ToastProvider } from '@/components/ksar/ToastProvider.jsx'
import AiProofPage from './AiProofPage.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true
const t = i18n.getFixedT('en-US')

const { get, post, downloadBlob } = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), downloadBlob: vi.fn() }))
let canPolicyEdit = true
let canAuditRead = true
vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ canPolicyEdit, canAuditRead }) }))
vi.mock('@/shared/lib/api.js', () => ({ api: { get: (...a) => get(...a), post: (...a) => post(...a) } }))
vi.mock('../lib/download.js', () => ({ downloadBlob: (...a) => downloadBlob(...a) }))

const FINISHED = 1_760_000_000 // 2025-10-09T08:53:20Z
const WHEN = '2025-10-09T08:53:20Z'
const ROWS = [
  { id: 'ai_guard_isolation', status: 'ok', detail: `AI guard cannot reach the internet: verified at ${WHEN}.` },
  { id: 'ai_guard_drill', status: 'ok', detail: 'Leak drill passed.' },
  { id: 'ai_guard_chain', status: 'ok', detail: `AI event record verified at ${WHEN} (12 events).` },
]
const okSummary = { sent: 10, sensitive: 7, caught: 7, controls: 3, leaked: 0, route_failures: 0, ok: true }
const failRows = [
  { app: 'claude', route: '/v1/messages', payload: 'p-card', got: 'reached_sink', ok: false, leaked: true },
  { app: 'gpt', route: '/chat', payload: 'p-key', got: 'blocked_before_guard', ok: false, hint: 'Synthetic hint about the URL policy.' },
  { app: 'fine', route: '/x', payload: 'p-ok', got: 'blocked', ok: true },
]
const state = {}
function reset() {
  Object.assign(state, {
    sensors: ROWS,
    runs: [{ id: 'run1', finished_at: FINISHED, ok: true, summary: okSummary, error: null }],
    run: { id: 'run1', ok: true, summary: okSummary, report: { results: [], limit: 'x' } },
    verify: { ok: true, rows: 12, checkpoints: 2, issues: [] },
    checkpoints: [{ seq_to: 12, seq_from: 1, rows: 12, made_at: FINISHED, key_id: 'abcd' }],
    keyId: 'SHA256:synthetic-fingerprint',
    cpError: false,
  })
}
function route(url, opts) {
  if (url === '/api/v1/honesty/status') return { data: { sensors: state.sensors } }
  if (url === '/api/v1/ai-guard/drill/runs') return { data: { runs: state.runs } }
  if (url.startsWith('/api/v1/ai-guard/drill/runs/')) return { data: typeof state.run === 'function' ? state.run() : state.run }
  if (url === '/api/v1/ai-guard/chain/verify') return { data: state.verify }
  if (url === '/api/v1/ai-guard/chain/checkpoints') {
    if (opts?.params?.limit !== 60) throw { response: { status: 422 } }
    if (state.cpError) throw { response: { status: 503, data: { detail: { code: 'store_unreadable' } } } }
    return { data: { checkpoints: state.checkpoints } }
  }
  if (url === '/api/v1/ai-guard/proof/public-key.pem') return { data: 'PEM', headers: { 'x-key-id': state.keyId } }
  throw new Error(`unexpected GET ${url} ${JSON.stringify(opts)}`)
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
            <AiProofPage />
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>,
    )
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}
const settle = (ms = 30) => act(async () => { await new Promise((r) => setTimeout(r, ms)) })
const button = (text) => [...document.querySelectorAll('button')].find((x) => x.textContent === text)
// Buttons that render only after a query resolves: poll (up to ~2 s) instead of a fixed settle().
const waitForButton = async (text, timeoutMs = 2000) => {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    const b = button(text)
    if (b) return b
    if (Date.now() > deadline) throw new Error(`button "${text}" did not appear within ${timeoutMs} ms`)
    await act(async () => { await new Promise((r) => setTimeout(r, 20)) })
  }
}
const click = async (text) => {
  const b = await waitForButton(text)
  await act(async () => { b.click() })
}

describe('AiProofPage', () => {
  beforeEach(() => {
    canPolicyEdit = true
    canAuditRead = true
    reset()
    get.mockImplementation(async (url, opts) => route(url, opts))
    post.mockResolvedValue({ data: null })
  })
  afterEach(() => {
    document.body.innerHTML = ''
    vi.useRealTimers()
    vi.clearAllMocks()
  })

  it('shows the isolation row as verified with its time', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('No way out')
    expect(container.textContent).toContain('Leak drill')
    expect(container.textContent).toContain('AI event record')
    expect(container.textContent).toContain(`AI guard cannot reach the internet: verified at ${WHEN}.`)
    const chip = [...container.querySelectorAll('[data-tone]')].find((c) => c.textContent === 'OK')
    expect(chip).toBeTruthy()
    cleanup()
  })

  it('shows an unknown or failed isolation row with its own words, never a verified one', async () => {
    state.sensors = [{ id: 'ai_guard_isolation', status: 'fail', detail: 'AI guard isolation check failed: dns.' }]
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('AI guard isolation check failed: dns.')
    expect(container.textContent).not.toContain('verified at')
    cleanup()
  })

  it('run leak drill posts, polls every 3 s and shows the result', async () => {
    state.runs = []
    let polls = 0
    state.run = () => (++polls < 2 ? { id: 'n1', state: 'running' } : { id: 'n1', ok: true, summary: okSummary, report: { results: [] } })
    post.mockImplementation(async (url) => {
      if (url === '/api/v1/ai-guard/drill') {
        state.runs = [{ id: 'n1', finished_at: FINISHED, ok: true, summary: okSummary, error: null }]
        return { data: { id: 'n1' } }
      }
      return { data: null }
    })
    const { container, cleanup } = renderPage()
    await settle()
    vi.useFakeTimers()
    await click('Run leak drill')
    expect(post).toHaveBeenCalledWith('/api/v1/ai-guard/drill')
    expect(container.textContent).toContain('The drill is running.')
    const runGets = () => get.mock.calls.filter(([u]) => u === '/api/v1/ai-guard/drill/runs/n1').length
    await act(async () => { await vi.advanceTimersByTimeAsync(2900) })
    expect(runGets()).toBe(0)
    await act(async () => { await vi.advanceTimersByTimeAsync(200) })
    expect(runGets()).toBe(1)
    expect(container.textContent).toContain('The drill is running.')
    await act(async () => { await vi.advanceTimersByTimeAsync(3000) })
    expect(runGets()).toBeGreaterThanOrEqual(2)
    await act(async () => { await vi.advanceTimersByTimeAsync(100) })
    expect(container.textContent).not.toContain('The drill is running.')
    expect(container.textContent).toContain(
      `Leak drill passed at ${WHEN}: 7 of 7 sensitive test prompts caught; 3 harmless checks reached the drill check point.`,
    )
    cleanup()
  })

  it('stops polling after 120 s and says the drill is still running', async () => {
    state.run = { id: 'n1', state: 'running' }
    post.mockResolvedValue({ data: { id: 'n1' } })
    const { container, cleanup } = renderPage()
    await settle()
    vi.useFakeTimers()
    await click('Run leak drill')
    await act(async () => { await vi.advanceTimersByTimeAsync(125_000) })
    const n = get.mock.calls.filter(([u]) => u === '/api/v1/ai-guard/drill/runs/n1').length
    expect(n).toBeLessThanOrEqual(40)
    expect(container.textContent).toContain('The drill is still running. Check back in a few minutes.')
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000) })
    expect(get.mock.calls.filter(([u]) => u === '/api/v1/ai-guard/drill/runs/n1').length).toBe(n)
    cleanup()
  })

  it('a 409 drill_running says a drill is already running', async () => {
    post.mockRejectedValue({ response: { status: 409, data: { detail: { code: 'drill_running' } } } })
    const { container, cleanup } = renderPage()
    await settle()
    await click('Run leak drill')
    await settle()
    expect(container.textContent).toContain('A leak drill is already running.')
    cleanup()
  })

  it('a failed drill lists the rows that got through, with plain words and the hint', async () => {
    const summary = { sent: 10, caught: 7, leaked: 2, route_failures: 1, ok: false }
    state.runs = [{ id: 'run1', finished_at: FINISHED, ok: false, summary, error: null }]
    state.run = { id: 'run1', ok: false, summary, report: { results: failRows } }
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain(`Leak drill failed at ${WHEN}: 2 test prompts got through, 1 route checks failed.`)
    const rows = [...container.querySelectorAll('tbody tr')].filter((r) => r.textContent.includes('p-'))
    expect(rows.length).toBe(2)
    expect(rows[0].textContent).toContain('claude')
    expect(rows[0].textContent).toContain('/v1/messages')
    expect(rows[0].textContent).toContain('p-card')
    expect(rows[0].textContent).toContain('Got through to the drill check point')
    expect(rows[1].textContent).toContain('Blocked before the guard')
    expect(rows[1].textContent).toContain('This site answered before the guard, for example because your URL policy blocks it.')
    expect(rows[1].textContent).not.toContain('Synthetic hint about the URL policy.')    // row 49: a known hint is translated
    expect(container.textContent).not.toContain('p-ok')
    cleanup()
  })

  it.each([
    ['drill_key_missing', 'Leak drill could not run at 2025-10-09T08:53:20Z: the drill key is missing. Run Setup again on the appliance console to create it.'],
    ['drill_key_invalid', 'Leak drill could not run at 2025-10-09T08:53:20Z: the drill key is not valid.'],
    ['drill_path_unverified', 'Leak drill failed at 2025-10-09T08:53:20Z: test prompts did not reach the drill check point, so the path could not be checked.'],
  ])('a drill that stopped with %s uses the ruled words', async (error, text) => {
    state.runs = [{ id: 'run1', finished_at: FINISHED, ok: false, summary: { sent: 0, caught: 0, leaked: 0, route_failures: 0, ok: false }, error }]
    state.run = { id: 'run1', ok: false, summary: state.runs[0].summary, report: { results: [], error } }
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain(text)
    cleanup()
  })

  it('labels a refused drill marker in the not-ok rows', async () => {
    const summary = { sent: 3, caught: 0, leaked: 0, route_failures: 3, ok: false }
    const results = [{ app: 'gpt', route: '/chat', payload: 'control', got: 'drill_marker_refused', ok: false }]
    state.runs = [{ id: 'run1', finished_at: FINISHED, ok: false, summary, error: 'drill_path_unverified' }]
    state.run = { id: 'run1', ok: false, summary, report: { results } }
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('The appliance refused the drill marker (check the drill key and restart the stack)')
    expect(container.textContent).not.toContain('drill_marker_refused')
    cleanup()
  })

  it('a runs-query error says the results cannot be read, not that no drill has run', async () => {
    get.mockImplementation(async (url, opts) => {
      if (url === '/api/v1/ai-guard/drill/runs') throw { response: { status: 503 } }
      return route(url, opts)
    })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('The leak drill results cannot be read right now.')
    expect(container.textContent).not.toContain('No leak drill has run yet.')
    cleanup()
  })

  it('a drill that sent nothing uses the ruled words', async () => {
    const summary = { sent: 0, caught: 0, leaked: 0, route_failures: 0, ok: false, reason: 'nothing_sent' }
    state.runs = [{ id: 'run1', finished_at: FINISHED, ok: false, summary, error: null }]
    state.run = { id: 'run1', ok: false, summary, report: { results: [] } }
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain(`Leak drill at ${WHEN} sent nothing: no AI tool is set to check or block.`)
    cleanup()
  })

  it('a drill that sent nothing because no checked tool is inspected says so (m4)', async () => {
    const summary = { sent: 0, caught: 0, leaked: 0, route_failures: 1, ok: false, reason: 'nothing_inspected' }
    state.runs = [{ id: 'run1', finished_at: FINISHED, ok: false, summary, error: null }]
    state.run = { id: 'run1', ok: false, summary, report: { results: [] } }
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain(
      `Leak drill at ${WHEN} sent nothing: no AI tool set to check has its sites inspected.`,
    )
    cleanup()
  })

  it('the drill section shows its doctor row, so an old result says it is old (m6)', async () => {
    state.sensors = [ROWS[0], { id: 'ai_guard_drill', status: 'unknown', detail: 'The last leak drill is older than 2 hours.' }, ROWS[2]]
    const { container, cleanup } = renderPage()
    await settle()
    const drill = container.querySelector('section[aria-label="Leak drill"]')
    expect(drill.textContent).toContain('The last leak drill is older than 2 hours.')
    expect([...drill.querySelectorAll('[data-tone]')].some((c) => c.textContent === 'Unknown')).toBe(true)
    cleanup()
  })

  it('while the runs load it says so, not that no drill has run (row 53)', async () => {
    let release
    get.mockImplementation(async (url, opts) => {
      if (url === '/api/v1/ai-guard/drill/runs') await new Promise((r) => { release = r })
      return route(url, opts)
    })
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('Loading the leak drill results…')
    expect(container.textContent).not.toContain('No leak drill has run yet.')
    release()
    await settle()
    cleanup()
  })

  it('an unknown hint is shown as the server sent it', async () => {
    const summary = { sent: 3, caught: 0, leaked: 0, route_failures: 1, ok: false }
    const results = [{ app: 'gpt', route: '/chat', payload: 'control', got: 'not_checked', ok: false, hint: 'Synthetic other hint.' }]
    state.runs = [{ id: 'run1', finished_at: FINISHED, ok: false, summary, error: null }]
    state.run = { id: 'run1', ok: false, summary, report: { results } }
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('Synthetic other hint.')
    cleanup()
  })

  it('read-only roles cannot run the drill or seal', async () => {
    canPolicyEdit = false
    const { container, cleanup } = renderPage()
    await settle()
    expect(button('Run leak drill')).toBeUndefined()
    expect(button('Seal now')).toBeUndefined()
    expect(container.textContent).toContain('report.json')
    cleanup()
  })

  it('downloads use the signed bytes endpoints through the authenticated client', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.querySelectorAll('a[href*="report"]').length).toBe(0)
    await click('report.json')
    await click('report.sig')
    await click('box-public-key.pem')
    expect(downloadBlob).toHaveBeenCalledWith('/api/v1/ai-guard/drill/runs/run1/report.json', 'report.json')
    expect(downloadBlob).toHaveBeenCalledWith('/api/v1/ai-guard/drill/runs/run1/report.sig', 'report.sig')
    expect(downloadBlob).toHaveBeenCalledWith('/api/v1/ai-guard/proof/public-key.pem', 'box-public-key.pem')
    cleanup()
  })

  it('shows how to check the signature and the limit sentence', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('Check the signature')
    expect(container.textContent).toContain(
      'openssl pkeyutl -verify -pubin -inkey box-public-key.pem -rawin -in report.json -sigfile report.sig',
    )
    expect(container.textContent).toContain(
      "The drill proves the guard and its path work; it does not prove a vendor's format has not changed.",
    )
    cleanup()
  })

  it('shows the key fingerprint with the keep-it-elsewhere sentence', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('SHA256:synthetic-fingerprint')
    expect(container.textContent).toContain(
      'Write this fingerprint down outside the appliance. A signature proves the record only against a key you kept.',
    )
    cleanup()
  })

  it('shows the chain row beside the last verification, including refused writes', async () => {
    state.sensors = [
      ...ROWS.slice(0, 2),
      { id: 'ai_guard_chain', status: 'fail', detail: 'AI events are not being recorded: 3 event batches were refused since 2025-10-09T08:00:00Z.' },
    ]
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('AI events are not being recorded: 3 event batches were refused since 2025-10-09T08:00:00Z.')
    expect(container.textContent).toContain('Last verification')
    expect([...container.querySelectorAll('[data-tone]')].some((c) => c.textContent === 'Failed')).toBe(true)
    cleanup()
  })

  it('shows an unknown chain row as unknown', async () => {
    state.sensors = [...ROWS.slice(0, 2), { id: 'ai_guard_chain', status: 'unknown', detail: 'The last AI event record check is older than a day.' }]
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('The last AI event record check is older than a day.')
    expect([...container.querySelectorAll('[data-tone]')].some((c) => c.textContent === 'Unknown')).toBe(true)
    cleanup()
  })

  it('loading the page does not run the chain verification', async () => {
    const { cleanup } = renderPage()
    await settle()
    expect(get.mock.calls.filter(([u]) => u === '/api/v1/ai-guard/chain/verify').length).toBe(0)
    cleanup()
  })

  it('Check now calls the verification once and shows the result', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).not.toContain('No problems found')
    await click('Check now')
    await settle()
    expect(get.mock.calls.filter(([u]) => u === '/api/v1/ai-guard/chain/verify').length).toBe(1)
    expect(container.textContent).toContain('No problems found in 12 events.')
    cleanup()
  })

  it('a role below auditor has no Check now', async () => {
    canAuditRead = false
    canPolicyEdit = false
    const { cleanup } = renderPage()
    await settle()
    expect(button('Check now')).toBeUndefined()
    cleanup()
  })

  it('asks for the checkpoints with limit 60', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    const call = get.mock.calls.find(([u]) => u === '/api/v1/ai-guard/chain/checkpoints')
    expect(call[1]).toEqual({ params: { limit: 60 } })
    expect(container.textContent).toContain('1–12')
    cleanup()
  })

  it('an unreadable checkpoint list says so, never that there are none', async () => {
    state.cpError = true
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('The checkpoint list cannot be read right now.')
    expect(container.textContent).not.toContain('No checkpoints yet.')
    cleanup()
  })

  it('an in-flight poll does not re-arm after unmount', async () => {
    state.run = { id: 'n1', state: 'running' }
    post.mockResolvedValue({ data: { id: 'n1' } })
    const { cleanup } = renderPage()
    await settle()
    vi.useFakeTimers()
    await click('Run leak drill')
    let release
    get.mockImplementation(async (url, opts) => {
      if (url === '/api/v1/ai-guard/drill/runs/n1') await new Promise((r) => { release = r })
      return route(url, opts)
    })
    await act(async () => { await vi.advanceTimersByTimeAsync(3100) })
    cleanup()
    release()
    await vi.advanceTimersByTimeAsync(0)
    const n = get.mock.calls.filter(([u]) => u === '/api/v1/ai-guard/drill/runs/n1').length
    await vi.advanceTimersByTimeAsync(20_000)
    expect(get.mock.calls.filter(([u]) => u === '/api/v1/ai-guard/drill/runs/n1').length).toBe(n)
  })

  it('lists checkpoints with json and sig downloads', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).toContain('1–12')
    await click('checkpoint.json')
    await click('checkpoint.sig')
    expect(downloadBlob).toHaveBeenCalledWith('/api/v1/ai-guard/chain/checkpoints/12/checkpoint.json', 'checkpoint-12.json')
    expect(downloadBlob).toHaveBeenCalledWith('/api/v1/ai-guard/chain/checkpoints/12/checkpoint.sig', 'checkpoint-12.sig')
    cleanup()
  })

  it('seal now posts, and a null answer says nothing is new', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    await click('Seal now')
    await settle()
    expect(post).toHaveBeenCalledWith('/api/v1/ai-guard/chain/checkpoint')
    expect(container.textContent).toContain('Nothing new to seal.')
    cleanup()
  })

  it('seal now reports what it sealed', async () => {
    post.mockResolvedValue({ data: { seq_from: 13, seq_to: 20, rows: 8 } })
    const { container, cleanup } = renderPage()
    await settle()
    await click('Seal now')
    await settle()
    expect(container.textContent).toContain('Sealed 8 events up to event 20.')
    cleanup()
  })

  it('makes no claim about vendors or the signature beyond the ruled sentences', async () => {
    const { container, cleanup } = renderPage()
    await settle()
    expect(container.textContent).not.toMatch(/real AI vendor|never leaves|nothing is sent|not sent to/i)
    expect(t('ai.proof.honesty')).not.toMatch(/vendor/i)
    cleanup()
  })
})
