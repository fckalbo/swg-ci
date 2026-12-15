// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import { LongTask, formatMeasureText, liveAnnouncement, progressPercent } from './LongTask.jsx'

afterEach(() => {
  vi.useRealTimers()
  document.body.innerHTML = ''
})

function measureBits(markup) {
  const valuetext = (markup.match(/aria-valuetext="([^"]*)"/) || [])[1] || ''
  const measureLine = (markup.match(/text-xs tabular-nums text-ink-slate">([^<]*)</) || [])[1] || ''
  return `${valuetext}\n${measureLine}`
}

const html = (node) => renderToStaticMarkup(node)

const baseTask = {
  id: 't-8f2a1c',
  kind: 'backup.restore',
  title: { key: 'task.title.backupRestore', params: { date: '2026-11-02' } },
  started_by: 'sara.l',
  started_at: '2026-12-11T14:02:10Z',
  updated_at: '2026-12-11T14:02:51Z',
  ended_at: null,
  state: 'running',
  waiting_on: null,
  now: { key: 'task.now.stagingLists', params: {} },
  steps: [
    { name: { key: 'task.step.checkFile' }, state: 'done', took_s: 3 },
    { name: { key: 'task.step.stageLists' }, state: 'current' },
    { name: { key: 'task.step.swap' }, state: 'pending' },
  ],
  measure: null,
  leave: ['page_ok'],
  cancellable: false,
  result: null,
  error: null,
  scope: null,
  visibility: ['admin', 'superadmin', 'auditor'],
}

describe('LongTask measure honesty (§7.2)', () => {
  it('shows no % without measure.total', () => {
    expect(progressPercent({ unit: 'lines', done: 620, total: null }, 'running')).toBeNull()
    const text = formatMeasureText({ unit: 'pcs', done: 31, total: null }, 'running', (k, p) => `${k}:${JSON.stringify(p || {})}`)
    expect(text).not.toMatch(/%/)
    const markup = html(
      <LongTask task={{ ...baseTask, measure: { unit: 'pcs', done: 31, total: null } }} size="card" />,
    )
    expect(measureBits(markup)).not.toMatch(/%/)
  })

  it('never shows 100 unless state is done', () => {
    expect(progressPercent({ unit: 'bytes', done: 120, total: 120 }, 'running')).toBe(99)
    expect(progressPercent({ unit: 'bytes', done: 120, total: 120 }, 'waiting')).toBe(99)
    expect(progressPercent({ unit: 'bytes', done: 120, total: 120 }, 'done')).toBe(100)
    const markup = html(
      <LongTask
        task={{
          ...baseTask,
          state: 'running',
          measure: { unit: 'bytes', done: 120, total: 120 },
        }}
        size="card"
      />,
    )
    expect(measureBits(markup)).not.toMatch(/\b100\s*%|100%/)
  })

  it('live region fires on state change and not on tick', async () => {
    vi.useFakeTimers()
    const host = document.createElement('div')
    document.body.appendChild(host)
    const root = createRoot(host)
    await act(async () => {
      root.render(<LongTask task={baseTask} size="card" />)
    })
    const live = host.querySelector('[role="status"]')
    expect(live).toBeTruthy()
    const before = live.textContent
    await act(async () => {
      vi.advanceTimersByTime(3000)
    })
    expect(host.querySelector('[role="status"]').textContent).toBe(before)
    await act(async () => {
      root.render(
        <LongTask task={{ ...baseTask, state: 'done', ended_at: '2026-12-11T14:20:00Z' }} size="card" />,
      )
    })
    expect(host.querySelector('[role="status"]').textContent).not.toBe(before)
    // Helper stays honest: a pure tick with unchanged state/step/pct announces nothing,
    // without a special-case reason flag that makes the assertion tautological.
    const tickOnly = liveAnnouncement(baseTask, { prevState: 'running', prevStep: 1, prevPctBucket: 0 })
    expect(tickOnly).toBe('')
    const onState = liveAnnouncement(
      { ...baseTask, state: 'done', ended_at: '2026-12-11T14:20:00Z' },
      { prevState: 'running', prevStep: 1, prevPctBucket: 0 },
    )
    expect(onState.length).toBeGreaterThan(0)
    await act(async () => {
      root.unmount()
    })
  })

  it('RTL bar fills from the inline end', async () => {
    await i18n.changeLanguage('ar-SA')
    const markup = html(
      <LongTask
        task={{
          ...baseTask,
          measure: { unit: 'bytes', done: 41.2, total: 120 },
        }}
        size="card"
      />,
    )
    expect(markup).toMatch(/data-long-task-bar/)
    expect(markup).toMatch(/data-bar-dir="rtl"/)
    await i18n.changeLanguage('en-US')
  })
})

describe('LongTask five states and sizes', () => {
  it.each(['running', 'waiting', 'done', 'failed', 'cancelled'])('renders state %s', (state) => {
    const task = {
      ...baseTask,
      state,
      waiting_on: state === 'waiting' ? { key: 'task.wait.cert', params: { thing: 'certificate service' } } : null,
      ended_at: state === 'running' || state === 'waiting' ? null : '2026-12-11T14:20:00Z',
      error:
        state === 'failed'
          ? { detail: 'boom', next: { key: 'task.next.tryAgain', params: {} }, log_path: '/var/log/amastan/priv.log' }
          : null,
    }
    const markup = html(<LongTask task={task} size="card" />)
    expect(markup).toContain(`data-long-task-state="${state}"`)
  })

  it.each(['card', 'page', 'row'])('renders size %s', (size) => {
    const markup = html(<LongTask task={baseTask} size={size} />)
    expect(markup).toContain(`data-long-task-size="${size}"`)
  })
})
