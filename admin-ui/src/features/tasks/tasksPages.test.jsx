// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import '@/i18n/index.js'

const apiGet = vi.fn()

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...args) => apiGet(...args),
    post: vi.fn(async () => ({ data: {} })),
  },
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => ({
    hydrated: true,
    user: { username: 'sara.l', roles: ['admin'] },
    isSuperadmin: false,
    isAdmin: true,
    canAuditRead: true,
    canPolicyEdit: true,
  }),
}))

afterEach(() => {
  document.body.innerHTML = ''
})

beforeEach(() => {
  apiGet.mockReset()
  apiGet.mockImplementation(async (_url, opts) => {
    const state = opts?.params?.state
    const all = [
      {
        id: 't-run',
        state: 'running',
        kind: 'backup.create',
        title: { key: 'task.title.backupCreate', params: {} },
        started_by: 'sara.l',
        started_at: '2026-12-11T14:02:10Z',
        updated_at: '2026-12-11T14:02:51Z',
        steps: [],
      },
      {
        id: 't-fail',
        state: 'failed',
        kind: 'list.import',
        title: { key: 'task.title.listImport', params: {} },
        started_by: 'sara.l',
        started_at: '2026-12-11T14:02:10Z',
        updated_at: '2026-12-11T14:02:51Z',
        steps: [],
      },
      {
        id: 't-done',
        state: 'done',
        kind: 'report.export',
        title: { key: 'task.title.reportExport', params: {} },
        started_by: 'sara.l',
        started_at: '2026-12-11T14:02:10Z',
        updated_at: '2026-12-11T14:02:51Z',
        ended_at: '2026-12-11T14:03:00Z',
        steps: [],
      },
    ]
    if (!state || state === 'all') return { data: { items: all } }
    const wanted = new Set(String(state).split(',').map((s) => s.trim()).filter(Boolean))
    return { data: { items: all.filter((t) => wanted.has(t.state)) } }
  })
})

async function mountTasksPage() {
  const { default: TasksPage } = await import('./TasksPage.jsx')
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const host = document.createElement('div')
  document.body.appendChild(host)
  const root = createRoot(host)
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <TasksPage />
        </MemoryRouter>
      </QueryClientProvider>,
    )
  })
  // Flush react-query fetches.
  await act(async () => {
    await Promise.resolve()
    await Promise.resolve()
    await new Promise((r) => setTimeout(r, 0))
  })
  return { host, root, qc }
}

describe('Tasks place', () => {
  it('renders the Tasks page head and never hides rows client-side by role', async () => {
    const { host, root } = await mountTasksPage()
    expect(host.textContent).toMatch(/Tasks|Tâches|المهام/)
    expect(host.innerHTML).not.toMatch(/filterRowsByRole|hideForRole/)
    await act(async () => root.unmount())
  })

  it('exports role default filters for today’s roles until W4-R', async () => {
    const { defaultFiltersForRole } = await import('./roleDefaults.js')
    expect(defaultFiltersForRole('admin')).toMatchObject({ states: expect.arrayContaining(['running', 'failed']) })
    expect(defaultFiltersForRole('policy_editor')).toMatchObject({ mine: true })
    expect(defaultFiltersForRole('auditor')).toMatchObject({ period: '30d' })
  })

  it('admin default filter requests running and failed together', async () => {
    const { root } = await mountTasksPage()
    const stateParams = apiGet.mock.calls
      .map((c) => c[1]?.params?.state)
      .filter((s) => s != null && s !== 'all')
    expect(stateParams.some((s) => String(s).includes('running') && String(s).includes('failed'))).toBe(true)
    await act(async () => root.unmount())
  })

  it('chip counts come from the unfiltered list', async () => {
    const { host, root } = await mountTasksPage()
    const doneChip = host.querySelector('[data-chip-id="done"]')
    expect(doneChip).toBeTruthy()
    expect(doneChip.getAttribute('data-count')).toBe('1')
    await act(async () => root.unmount())
  })

  it('shows the human title label, not the raw kind string', async () => {
    const { host, root } = await mountTasksPage()
    expect(host.textContent).not.toMatch(/backup\.create/)
    expect(host.textContent).toMatch(/Back up now|task\.title\.backupCreate/)
    await act(async () => root.unmount())
  })
})

describe('Tasks route role gate', () => {
  it('system routes wrap /tasks in RequireRole matching Tasks API auditor gate', () => {
    const file = fs.readFileSync(path.resolve('src/app/routes/system.jsx'), 'utf8')
    expect(file).toMatch(/RequireRole/)
    expect(file).toMatch(/need=["']auditor["']/)
    const tasksIdx = file.indexOf('path="/tasks"')
    const roleIdx = file.lastIndexOf('RequireRole', tasksIdx)
    expect(roleIdx).toBeGreaterThan(-1)
    expect(tasksIdx).toBeGreaterThan(roleIdx)
    // Cite the same role the Tasks API requires: sidecar/app/tasks/routes.py require_role("auditor").
  })
})
