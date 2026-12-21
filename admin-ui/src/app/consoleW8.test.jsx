// @vitest-environment happy-dom
import { act } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { mountForTest, settle, typeInto } from '@/shared/lib/mountForTest.jsx'

/**
 * W8 console switch: the console learns SWG_CONSOLE_W8 from GET /api/user/console
 * (require_role("console"), sidecar console_switch.py). Only an explicit {w8: true} turns the new
 * console on; anything else (false, missing field, error, 404 from an older sidecar, no console role)
 * is off: fail closed to the classic console.
 */
vi.unmock('@/app/consoleW8.js')

const h = vi.hoisted(() => ({ roles: ['admin'], answer: null, fail: null, never: false, defer: false, reply: null, hydrated: true, user: true }))

vi.mock('@/app/AuthContext.jsx', async () => {
  const { roleFlagsFromRoles: flags } = await import('@/app/consoleRoles.js')
  return {
    useAuth: () => ({ hydrated: h.hydrated, user: h.user ? { roles: h.roles } : null, ...flags(h.roles) }),
  }
})
vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: vi.fn(async (url) => {
      if (url !== '/api/user/console') throw new Error(`unexpected GET ${url}`)
      if (h.never) return new Promise(() => {})
      if (h.defer) {
        return new Promise((resolve, reject) => {
          h.reply = { ok: (data) => resolve({ data }), fail: reject }
        })
      }
      if (h.fail) throw h.fail
      return { data: h.answer }
    }),
  },
}))

const { api } = await import('@/shared/lib/api.js')
const { useConsoleW8, CONSOLE_W8_WAIT_MS } = await import('./consoleW8.js')
const { ConsoleSwitch } = await import('./ConsoleSwitch.jsx')

function Probe() {
  const s = useConsoleW8()
  return <output data-state={JSON.stringify(s)} />
}

async function stateFor(setup) {
  Object.assign(h, { roles: ['admin'], answer: null, fail: null, never: false, hydrated: true, user: true }, setup)
  const m = await mountForTest(<Probe />)
  await settle(4)
  const s = JSON.parse(m.host.querySelector('output').getAttribute('data-state'))
  await m.unmount()
  return s
}

afterEach(() => {
  vi.mocked(api.get).mockClear()
  Object.assign(h, { defer: false, reply: null })
  vi.useRealTimers()
})

describe('useConsoleW8 (fail closed)', () => {
  it('on only when the server answers {w8: true}', async () => {
    expect(await stateFor({ answer: { w8: true } })).toEqual({ ready: true, on: true })
    expect(vi.mocked(api.get).mock.calls.map((c) => c[0])).toEqual(['/api/user/console'])
  })

  it.each([
    ['w8 false', { answer: { w8: false } }],
    ['field missing', { answer: {} }],
    ['w8 "true" string', { answer: { w8: 'true' } }],
    ['404 (older sidecar)', { fail: Object.assign(new Error('404'), { response: { status: 404 } }) }],
    ['503', { fail: Object.assign(new Error('503'), { response: { status: 503 } }) }],
    ['network error', { fail: new Error('Network Error') }],
  ])('off when %s', async (_name, setup) => {
    expect(await stateFor(setup)).toEqual({ ready: true, on: false })
  })

  it('a session without a console role is off and does not ask', async () => {
    expect(await stateFor({ roles: ['viewer'] })).toEqual({ ready: true, on: false })
    expect(await stateFor({ roles: [] })).toEqual({ ready: true, on: false })
    expect(vi.mocked(api.get)).not.toHaveBeenCalled()
  })

  it('not signed in yet: off and no request', async () => {
    expect(await stateFor({ user: false })).toEqual({ ready: true, on: false })
    expect(await stateFor({ hydrated: false })).toEqual({ ready: true, on: false })
    expect(vi.mocked(api.get)).not.toHaveBeenCalled()
  })

  it('while the answer is pending: not ready and off; after the wait: ready and off', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    Object.assign(h, { roles: ['admin'], answer: null, fail: null, never: true, hydrated: true, user: true })
    const m = await mountForTest(<Probe />)
    await settle(2)
    const read = () => JSON.parse(m.host.querySelector('output').getAttribute('data-state'))
    expect(read()).toEqual({ ready: false, on: false })
    await vi.advanceTimersByTimeAsync(CONSOLE_W8_WAIT_MS + 10)
    await settle(2)
    expect(read()).toEqual({ ready: true, on: false })
    await m.unmount()
  })
})

/**
 * Review P3 (w8-switch-review): the console state is read again, so a flip of SWG_CONSOLE_W8 on -> off
 * takes effect without a full reload. The answer is fresh for 60 s; after that a window focus or a
 * reconnect reads it again. Unknown is off: while that read runs, or when it fails, the hook says
 * {ready: true, on: false} (the classic console), never "on".
 */
/**
 * CTO ruling on the refetch: no answer yet (first load) = off; an error (404/403/503/network) = off; a
 * background refetch keeps the last confirmed answer until the new one arrives (the server gate still
 * refuses switched routes, so a stale "on" can only give honest 404 widgets). A confirmed flip takes
 * effect at the next refetch.
 */
describe('useConsoleW8 reads the switch again (focus, reconnect, 60 s)', () => {
  const STALE_MS = 60_000
  const consoleCalls = () => vi.mocked(api.get).mock.calls.filter((c) => c[0] === '/api/user/console').length

  async function mountRecording() {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    Object.assign(h, { roles: ['admin'], answer: { w8: true }, fail: null, never: false, hydrated: true, user: true })
    const seen = []
    function Recorder() {
      const s = useConsoleW8()
      seen.push(s)
      return <output data-state={JSON.stringify(s)} />
    }
    const m = await mountForTest(<Recorder />)
    await settle(4)
    const read = () => JSON.parse(m.host.querySelector('output').getAttribute('data-state'))
    return { m, seen, read }
  }
  const fire = async (type) => {
    await act(async () => {
      window.dispatchEvent(new Event(type))
    })
    await settle(4)
  }
  const focus = () => fire('visibilitychange')
  const reconnect = async () => {
    await fire('offline')
    await fire('online')
  }

  it('on -> off on window focus once the answer is older than 60 s, without a reload', async () => {
    const { m, read } = await mountRecording()
    expect(read()).toEqual({ ready: true, on: true })
    expect(consoleCalls()).toBe(1)

    h.answer = { w8: false }
    await vi.advanceTimersByTimeAsync(STALE_MS / 2)
    await focus()
    expect(consoleCalls(), 'still fresh at 30 s: no new read').toBe(1)
    expect(read()).toEqual({ ready: true, on: true })

    await vi.advanceTimersByTimeAsync(STALE_MS / 2 + 1000)
    await focus()
    expect(consoleCalls(), 'stale after 60 s: focus reads again').toBe(2)
    expect(read()).toEqual({ ready: true, on: false })
    await m.unmount()
  })

  it('on -> off on reconnect once the answer is older than 60 s', async () => {
    const { m, read } = await mountRecording()
    expect(read()).toEqual({ ready: true, on: true })
    h.answer = { w8: false }
    await vi.advanceTimersByTimeAsync(STALE_MS + 1000)
    await reconnect()
    expect(consoleCalls()).toBe(2)
    expect(read()).toEqual({ ready: true, on: false })
    await m.unmount()
  })

  it('while a background read runs: the last confirmed answer holds; the new answer then takes effect', async () => {
    const { m, seen, read } = await mountRecording()
    expect(read()).toEqual({ ready: true, on: true })
    h.defer = true
    await vi.advanceTimersByTimeAsync(STALE_MS + 1000)
    const from = seen.length
    await focus()
    expect(consoleCalls()).toBe(2)
    expect(read()).toEqual({ ready: true, on: true })
    expect(seen.slice(from).filter((s) => !s.on || !s.ready), 'no render drops to classic while the read runs').toEqual([])

    await act(async () => h.reply.ok({ w8: false }))
    await settle(4)
    expect(read(), 'confirmed flip on -> off').toEqual({ ready: true, on: false })
    await m.unmount()
  })

  it('when the new read fails: classic console (ready, off); a later good read turns it back on', async () => {
    const { m, seen, read } = await mountRecording()
    expect(read()).toEqual({ ready: true, on: true })
    h.fail = Object.assign(new Error('503'), { response: { status: 503 } })
    await vi.advanceTimersByTimeAsync(STALE_MS + 1000)
    const from = seen.length
    await focus()
    expect(consoleCalls()).toBe(2)
    expect(read()).toEqual({ ready: true, on: false })
    expect(seen.slice(from).filter((s) => s.on), 'no render says on after the failed read').toEqual([])

    h.fail = null
    h.answer = { w8: true }
    await vi.advanceTimersByTimeAsync(STALE_MS + 1000)
    await focus()
    expect(consoleCalls()).toBe(3)
    expect(read()).toEqual({ ready: true, on: true })
    await m.unmount()
  })
})

describe('"/" (ConsoleSwitch) across a background read', () => {
  const STALE_MS = 60_000
  function DashboardWithDraft() {
    return <input data-testid="w8-draft" defaultValue="" aria-label="draft" />
  }
  const tree = <ConsoleSwitch on={<DashboardWithDraft />} off={<p data-testid="classic">classic</p>} />
  const focus = async () => {
    await act(async () => {
      window.dispatchEvent(new Event('visibilitychange'))
    })
    await settle(4)
  }

  it('on: a read in flight keeps the W8 page mounted and an unsaved edit survives; an error goes classic', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    Object.assign(h, { roles: ['admin'], answer: { w8: true }, fail: null, never: false, hydrated: true, user: true })
    const m = await mountForTest(tree)
    await settle(4)
    const draft = () => m.host.querySelector('[data-testid="w8-draft"]')
    const classic = () => m.host.querySelector('[data-testid="classic"]')
    await typeInto(draft(), 'unsaved layout name')

    h.defer = true
    await vi.advanceTimersByTimeAsync(STALE_MS + 1000)
    const before = draft()
    await focus()
    expect(vi.mocked(api.get)).toHaveBeenCalledTimes(2)
    expect(classic(), 'no classic page during the read').toBeNull()
    expect(draft(), 'same element, not remounted').toBe(before)
    expect(draft().value).toBe('unsaved layout name')

    await act(async () => h.reply.ok({ w8: true }))
    await settle(4)
    expect(draft()).toBe(before)
    expect(draft().value).toBe('unsaved layout name')

    await vi.advanceTimersByTimeAsync(STALE_MS + 1000)
    await focus()
    await act(async () => h.reply.fail(Object.assign(new Error('403'), { response: { status: 403 } })))
    await settle(4)
    expect(classic(), 'error = off').not.toBeNull()
    expect(draft()).toBeNull()
    await m.unmount()
  })

  it('first load: never the W8 page before the answer; classic after the wait; on once the answer says so', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    Object.assign(h, { roles: ['admin'], answer: null, fail: null, never: false, defer: true, hydrated: true, user: true })
    const m = await mountForTest(tree)
    await settle(2)
    const draft = () => m.host.querySelector('[data-testid="w8-draft"]')
    const classic = () => m.host.querySelector('[data-testid="classic"]')
    expect(draft()).toBeNull()
    await vi.advanceTimersByTimeAsync(CONSOLE_W8_WAIT_MS + 10)
    await settle(2)
    expect(draft()).toBeNull()
    expect(classic()).not.toBeNull()
    await act(async () => h.reply.ok({ w8: true }))
    await settle(4)
    expect(draft()).not.toBeNull()
    await m.unmount()
  })
})
