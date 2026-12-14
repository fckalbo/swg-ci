// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import '@/i18n/index.js'
import { EnrolmentPanel } from './EnrolmentPanel.jsx'
import { RecoveryCodesOnce } from './RecoveryCodesOnce.jsx'
import { ForcedPasswordChangeForm } from './ForcedPasswordChangeForm.jsx'
import * as signInApi from './signInApi.js'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const SECRET = 'JBSWY3DPEHPK3PXP'
const OTPAUTH = `otpauth://totp/Amastan:admin?secret=${SECRET}`
const RECOVERY = ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH']
const COMPLETION = 'completion_token_xyz_12345'
const API_TOKEN = 'amst_live_example_secret_value_never_store'
const ENROL_TOKEN = 'enrolment_token_abc_never_store'
const PASSWORD = 'spring-tide-console-99'

function wrap(node) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return (
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>
  )
}

function assertNeverSawSecrets(spies, secrets) {
  for (const spy of spies) {
    for (const call of spy.mock.calls) {
      const joined = call.map((x) => String(x)).join(' ')
      for (const s of secrets) {
        expect(joined.includes(s), `leak via ${spy.getMockName?.() || 'spy'}: ${joined.slice(0, 120)}`).toBe(
          false,
        )
      }
    }
  }
}

describe('sensitive values never reach storage, history, console, or document.cookie', () => {
  let host
  let root
  let spies

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    spies = [
      vi.spyOn(Storage.prototype, 'setItem'),
      vi.spyOn(window.history, 'pushState'),
      vi.spyOn(window.history, 'replaceState'),
      vi.spyOn(console, 'log'),
      vi.spyOn(console, 'info'),
      vi.spyOn(console, 'debug'),
      vi.spyOn(console, 'warn'),
      vi.spyOn(console, 'error'),
    ]
    try {
      vi.spyOn(window.localStorage, 'setItem')
      vi.spyOn(window.sessionStorage, 'setItem')
    } catch {
      // prototype spy covers happy-dom
    }
    const cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie')
    if (cookieDesc?.set) {
      spies.push(vi.spyOn(document, 'cookie', 'set'))
    }
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    vi.restoreAllMocks()
  })

  it('EnrolmentPanel confirm → recovery → complete does not persist secrets', async () => {
    vi.spyOn(signInApi, 'totpEnrollRequest').mockResolvedValue({
      secret: SECRET,
      otpauth_uri: OTPAUTH,
    })
    vi.spyOn(signInApi, 'totpConfirmEnrollmentRequest').mockResolvedValue({
      recovery_codes: RECOVERY,
      completion_token: COMPLETION,
    })
    vi.spyOn(signInApi, 'totpCompleteEnrollmentRequest').mockResolvedValue({
      session: true,
      user: { username: 'admin', roles: ['admin'], tenant_id: 'global' },
    })

    await act(async () => {
      root.render(
        wrap(
          <EnrolmentPanel
            enrollmentToken={ENROL_TOKEN}
            onSession={() => {}}
            onCancel={() => {}}
          />,
        ),
      )
    })
    await act(async () => {
      await Promise.resolve()
    })
    expect(host.textContent).toContain(SECRET)

    const codeInput = host.querySelector('#enrol-code')
    await act(async () => {
      const native = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')
      native.set.call(codeInput, '123456')
      codeInput.dispatchEvent(new Event('input', { bubbles: true }))
      host.querySelector('form')?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    })
    await act(async () => {
      await Promise.resolve()
    })
    expect(host.textContent).toContain(RECOVERY[0])

    const checkbox = host.querySelector('[data-testid="recovery-codes-saved"]')
    await act(async () => {
      checkbox.checked = true
      checkbox.dispatchEvent(new Event('change', { bubbles: true }))
    })
    const continueBtn = [...host.querySelectorAll('button')].find((b) => !b.disabled && /continue|continuar|weiter|继续|続ける|متابعة|继续|Continuer/i.test(b.textContent || ''))
    await act(async () => {
      continueBtn?.click()
      await Promise.resolve()
    })

    assertNeverSawSecrets(spies, [SECRET, OTPAUTH, ...RECOVERY, COMPLETION, ENROL_TOKEN])
  })

  it('RecoveryCodesOnce does not persist codes', () => {
    act(() => {
      root.render(wrap(<RecoveryCodesOnce codes={RECOVERY} onContinue={() => {}} />))
    })
    assertNeverSawSecrets(spies, RECOVERY)
  })

  it('ForcedPasswordChangeForm does not persist the new password', async () => {
    vi.spyOn(signInApi, 'forcedPasswordChangeRequest').mockResolvedValue({
      session: true,
      user: { username: 'admin2', roles: ['admin'], tenant_id: 'global' },
    })
    await act(async () => {
      root.render(
        wrap(
          <ForcedPasswordChangeForm
            username="admin2"
            onSession={() => {}}
            onEnrolmentRequired={() => {}}
          />,
        ),
      )
    })
    const inputs = host.querySelectorAll('input')
    await act(async () => {
      const native = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')
      native.set.call(inputs[0], 'temp-password-12')
      inputs[0].dispatchEvent(new Event('input', { bubbles: true }))
      native.set.call(inputs[1], PASSWORD)
      inputs[1].dispatchEvent(new Event('input', { bubbles: true }))
      host.querySelector('form')?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
      await Promise.resolve()
    })
    assertNeverSawSecrets(spies, [PASSWORD, 'temp-password-12'])
  })

  it('negative control: deliberately leaking stub fails the assertion', () => {
    const secrets = [SECRET]
    // Deliberate leak through the same Storage.prototype.setItem spy the suite watches.
    Storage.prototype.setItem.call(window.sessionStorage, 'leak', SECRET)
    let failed = false
    try {
      assertNeverSawSecrets(spies, secrets)
    } catch {
      failed = true
    }
    expect(failed).toBe(true)
  })
})

describe('LTR mono secrets under dir=rtl', () => {
  let host
  let root

  beforeEach(() => {
    host = document.createElement('div')
    host.setAttribute('dir', 'rtl')
    document.body.setAttribute('dir', 'rtl')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
    document.body.removeAttribute('dir')
    vi.restoreAllMocks()
  })

  it('enrolment secret, otpauth link, recovery codes and one-time field stay dir=ltr mono', async () => {
    vi.spyOn(signInApi, 'totpEnrollRequest').mockResolvedValue({
      secret: SECRET,
      otpauth_uri: OTPAUTH,
    })
    await act(async () => {
      root.render(
        <EnrolmentPanel enrollmentToken={ENROL_TOKEN} onSession={() => {}} onCancel={() => {}} />,
      )
    })
    await act(async () => {
      await Promise.resolve()
    })
    const secretEl = host.querySelector('[data-testid="enrol-secret"]')
    const linkEl = host.querySelector('[data-testid="enrol-otpauth"]')
    const codeInput = host.querySelector('#enrol-code')
    expect(secretEl?.getAttribute('dir')).toBe('ltr')
    expect(secretEl?.className).toMatch(/font-mono/)
    expect(linkEl?.getAttribute('dir')).toBe('ltr')
    expect(linkEl?.className).toMatch(/font-mono/)
    expect(codeInput?.getAttribute('dir')).toBe('ltr')
    expect(codeInput?.className).toMatch(/font-mono/)

    vi.spyOn(signInApi, 'totpConfirmEnrollmentRequest').mockResolvedValue({
      recovery_codes: RECOVERY,
      completion_token: COMPLETION,
    })
    await act(async () => {
      const native = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')
      native.set.call(codeInput, '123456')
      codeInput.dispatchEvent(new Event('input', { bubbles: true }))
      host.querySelector('form')?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
      await Promise.resolve()
    })
    const list = host.querySelector('[data-testid="recovery-codes-once"] ol')
    expect(list?.getAttribute('dir')).toBe('ltr')
    for (const li of list?.querySelectorAll('li') || []) {
      expect(li.getAttribute('dir')).toBe('ltr')
      expect(li.className).toMatch(/font-mono/)
    }
  })
})
