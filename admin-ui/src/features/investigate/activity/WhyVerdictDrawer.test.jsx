// @vitest-environment happy-dom
/** W2-PF10 (persona Samira, finding 21): the "why" panel says what decided the row, in one sentence. */
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { WhyVerdictDrawer } from './WhyVerdictDrawer.jsx'

vi.mock('@/app/AuthContext.jsx', () => ({ useAuth: () => ({ canPolicyEdit: false }) }))

function open(row) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  act(() => {
    root.render(
      <MemoryRouter>
        <WhyVerdictDrawer row={row} open onClose={() => {}} />
      </MemoryRouter>,
    )
  })
  return { text: document.body.textContent || '', cleanup: () => act(() => root.unmount()) }
}

const base = { id: 'r1', timestamp: new Date().toISOString(), destination: 'tiktok.com', url: 'https://tiktok.com', client_ip: '10.0.3.2' }

describe('WhyVerdictDrawer (W2-PF10)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('a cached block of a block-listed site says the block list decided it, never "not on any list"', () => {
    const { text, cleanup } = open({ ...base, action: 'block', verdict: 'block', decided_by: 'l2_cache', cached_from: 'block_list' })
    expect(text).toMatch(/Your block list/)
    expect(text).toMatch(/earlier decision/i)
    expect(text).not.toMatch(/Not on any list/)
    cleanup()
  })

  it('an allowed connection is not called refused', () => {
    const { text, cleanup } = open({ ...base, action: 'allow', verdict: 'allow', decided_by: 'connect_policy', reason: 'inspected' })
    expect(text).not.toMatch(/refused/i)
    expect(text).not.toMatch(/Not on any list/)
    cleanup()
  })

  it('a cached row without a recorded reason says it was not recorded', () => {
    const { text, cleanup } = open({ ...base, action: 'block', verdict: 'block', decided_by: 'l2_cache' })
    expect(text).toMatch(/not recorded/i)
    expect(text).not.toMatch(/Not on any list/)
    cleanup()
  })
})
