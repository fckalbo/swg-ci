// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { RecoveryCodesOnce } from './RecoveryCodesOnce.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

describe('RecoveryCodesOnce', () => {
  let host
  let root
  let setItemLocal
  let setItemSession

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    setItemLocal = vi.spyOn(Storage.prototype, 'setItem')
    // sessionStorage shares Storage.prototype.setItem on happy-dom in some builds;
    // also spy the concrete objects when available.
    try {
      vi.spyOn(window.localStorage, 'setItem')
      vi.spyOn(window.sessionStorage, 'setItem')
    } catch {
      // prototype spy is enough
    }
    setItemSession = window.sessionStorage?.setItem
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    vi.restoreAllMocks()
  })

  it('shows codes once and never writes them to local or session storage', () => {
    const codes = ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH']
    act(() => {
      root.render(<RecoveryCodesOnce codes={codes} onContinue={() => {}} />)
    })
    expect(host.textContent).toContain('AAAA-BBBB-CCCC-DDDD')
    expect(host.querySelector('[data-testid="recovery-codes-once"]')).toBeTruthy()
    const continueBtn = [...host.querySelectorAll('button')].find((b) =>
      /continue|continuar|weiter|继续|続ける|متابعة/i.test(b.textContent || ''),
    )
    expect(continueBtn?.disabled).toBe(true)
    const checkbox = host.querySelector('[data-testid="recovery-codes-saved"]')
    act(() => {
      checkbox.checked = true
      checkbox.dispatchEvent(new Event('change', { bubbles: true }))
    })
    // No storage writes of recovery codes
    const allSetItemCalls = setItemLocal.mock.calls
    for (const call of allSetItemCalls) {
      const joined = call.map(String).join(' ')
      expect(joined.includes('AAAA-BBBB')).toBe(false)
      expect(joined.toLowerCase().includes('recovery')).toBe(false)
    }
    if (typeof setItemSession === 'function' && setItemSession.mock) {
      for (const call of setItemSession.mock.calls) {
        expect(call.map(String).join(' ').includes('AAAA-BBBB')).toBe(false)
      }
    }
  })
})
