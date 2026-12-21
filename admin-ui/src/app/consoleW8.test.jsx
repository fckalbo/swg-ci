// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { mountForTest, settle } from '@/shared/lib/mountForTest.jsx'

/**
 * W8 console switch: the console learns SWG_CONSOLE_W8 from GET /api/user/console
 * (require_role("console"), sidecar console_switch.py). Only an explicit {w8: true} turns the new
 * console on; anything else (false, missing field, error, 404 from an older sidecar, no console role)
 * is off: fail closed to the classic console.
 */
vi.unmock('@/app/consoleW8.js')

const h = vi.hoisted(() => ({ roles: ['admin'], answer: null, fail: null, never: false, hydrated: true, user: true }))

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
      if (h.fail) throw h.fail
      return { data: h.answer }
    }),
  },
}))

const { api } = await import('@/shared/lib/api.js')
const { useConsoleW8, CONSOLE_W8_WAIT_MS } = await import('./consoleW8.js')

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
