// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const hoisted = vi.hoisted(() => ({
  regen: vi.fn(),
}))

vi.mock('./signInApi.js', () => ({
  totpRegenerateRecoveryRequest: (...args) => hoisted.regen(...args),
}))

const { RegenerateRecoveryDialog } = await import('./RegenerateRecoveryDialog.jsx')

const CODES = ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH']

function dialogRoot() {
  return document.body.querySelector('[role="alertdialog"], [role="dialog"]')
}

describe('RegenerateRecoveryDialog — confirm step portal and accessibility', () => {
  let host
  let root
  let onClose

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    onClose = vi.fn()
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    document.body.querySelectorAll('.ksar-dialog').forEach((el) => el.closest('.fixed')?.remove())
    vi.restoreAllMocks()
  })

  it('renders the confirm dialog in a body portal with modal semantics and focus', async () => {
    await act(async () => {
      root.render(<RegenerateRecoveryDialog open onClose={onClose} />)
    })
    const dialog = dialogRoot()
    expect(dialog).toBeTruthy()
    expect(host.contains(dialog)).toBe(false)
    expect(dialog?.getAttribute('aria-modal')).toBe('true')
    expect(dialog?.getAttribute('aria-labelledby')).toBeTruthy()
    const labelled = document.getElementById(dialog.getAttribute('aria-labelledby'))
    expect(labelled?.textContent).toMatch(/recovery|recuperación|récupération|Wiederherstellung|リカバリー|恢复|استرداد/i)
    expect(dialog.contains(document.activeElement)).toBe(true)
  })

  it('closes the confirm dialog on Escape and via Cancel', async () => {
    await act(async () => {
      root.render(<RegenerateRecoveryDialog open onClose={onClose} />)
    })
    await act(async () => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    })
    expect(onClose).toHaveBeenCalledTimes(1)

    onClose.mockClear()
    await act(async () => {
      root.render(<RegenerateRecoveryDialog open onClose={onClose} />)
    })
    const cancel = [...document.body.querySelectorAll('button')].find((b) =>
      /^cancel$|^annuler$|^abbrechen$|^キャンセル$|^取消$|^إلغاء$/i.test((b.textContent || '').trim()),
    )
    await act(async () => {
      cancel?.click()
    })
    expect(onClose).toHaveBeenCalledTimes(1)
  })
})

describe('RegenerateRecoveryDialog — codes step cannot be left without the tick', () => {
  let host
  let root
  let onClose

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    onClose = vi.fn()
    hoisted.regen.mockReset()
    hoisted.regen.mockResolvedValue({ recovery_codes: CODES })
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    vi.restoreAllMocks()
  })

  async function showCodes() {
    await act(async () => {
      root.render(<RegenerateRecoveryDialog open onClose={onClose} />)
    })
    const input = document.querySelector('#regen-totp')
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set
    await act(async () => {
      setter.call(input, '123456')
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    const confirm = [...document.body.querySelectorAll('button')].find((b) =>
      /create new|criar novos|neue|créer|创建新|新しい|إنشاء/i.test(b.textContent || ''),
    )
    await act(async () => {
      confirm?.click()
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(host.querySelector('[data-testid="recovery-codes-once"]')).toBeTruthy()
    expect(host.textContent).toContain(CODES[0])
  }

  it('has no Cancel and no Dialog Confirm while codes are shown', async () => {
    await showCodes()
    const buttons = [...host.querySelectorAll('button')].map((b) => (b.textContent || '').trim())
    expect(buttons.some((t) => /^cancel$|^annuler$|^abbrechen$|^キャンセル$|^取消$|^إلغاء$/i.test(t))).toBe(
      false,
    )
    // Dialog confirm that skips the tick must not be present (RecoveryCodesOnce continue stays disabled).
    const continueBtn = [...host.querySelectorAll('button')].find((b) =>
      /continue|continuar|weiter|继续|続ける|متابعة|Continuer/i.test(b.textContent || ''),
    )
    expect(continueBtn?.disabled).toBe(true)
  })

  it('Escape does not close while codes are shown', async () => {
    await showCodes()
    await act(async () => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    })
    expect(onClose).not.toHaveBeenCalled()
    expect(host.querySelector('[data-testid="recovery-codes-once"]')).toBeTruthy()
  })

  it('click outside (scrim) does not close while codes are shown', async () => {
    await showCodes()
    const scrim = host.querySelector('.bg-\\[var\\(--scrim\\)\\]') || document.querySelector('[class*="scrim"]')
    // Inline codes view has no scrim; if one appears it must not dismiss.
    if (scrim) {
      await act(async () => {
        scrim.dispatchEvent(new MouseEvent('click', { bubbles: true }))
      })
    }
    expect(onClose).not.toHaveBeenCalled()
    expect(host.textContent).toContain(CODES[0])
  })

  it('only the saved tick + continue closes', async () => {
    await showCodes()
    const checkbox = host.querySelector('[data-testid="recovery-codes-saved"]')
    await act(async () => {
      checkbox.click()
    })
    const continueBtn = [...host.querySelectorAll('button')].find((b) =>
      /continue|continuar|weiter|继续|続ける|متابعة|Continuer/i.test(b.textContent || ''),
    )
    expect(continueBtn?.disabled).toBe(false)
    await act(async () => {
      continueBtn.click()
    })
    expect(onClose).toHaveBeenCalledTimes(1)
  })
})
