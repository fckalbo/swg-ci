// @vitest-environment happy-dom
/**
 * W6F LABA-12 round 2 (CTO ruling 2026-12-20): when time sync corrects a clock that ran ahead,
 * the licence ends that much earlier. The Licence page says how much licence time was lost, in
 * en / fr / ar, and a superadmin can give it back with an audited reset
 * (POST /admin/license/clock/reset) after a confirmation that names the time.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '@/i18n/index.js'
import LicencePanel from './LicencePanel.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const h = vi.hoisted(() => ({
  auth: { isAdmin: true, isSuperadmin: true, canAuditRead: true, canPolicyEdit: false },
  clock: { now: 1797792442, highwater: 1797793642, licence_clock: 1797793642, behind_seconds: 1200, skew_seconds: 300, rolled_back: true },
  get: vi.fn(),
  post: vi.fn(),
}))

vi.mock('@/app/AuthContext.jsx', () => ({
  useAuth: () => h.auth,
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: {
    get: (...args) => h.get(...args),
    post: (...args) => h.post(...args),
    put: vi.fn(async () => ({ data: {} })),
  },
}))

const STATUS = {
  status: 'ACTIVE',
  lic_id: 'lic-laba12',
  expires_at: 1797792442 + 300 * 86400,
  enabled_features: ['category_blocking'],
}

function minutes(locale, n) {
  return new Intl.NumberFormat(locale, { style: 'unit', unit: 'minute', unitDisplay: 'long' }).format(n)
}

function setInputValue(el, value) {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set
  act(() => {
    setter.call(el, value)
    el.dispatchEvent(new Event('input', { bubbles: true }))
    el.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

async function settle() {
  // React Query notifies on a 0 ms timer, so let timers run, not only microtasks.
  for (let i = 0; i < 5; i += 1) {
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
  }
}

async function renderPanel() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  await act(async () => {
    root.render(
      <QueryClientProvider client={qc}>
        <LicencePanel />
      </QueryClientProvider>,
    )
  })
  await settle()
  return {
    container,
    cleanup: () => {
      act(() => root.unmount())
      container.remove()
    },
  }
}

function buttonByText(re, scope = document) {
  return [...scope.querySelectorAll('button')].find((b) => re.test(b.textContent || ''))
}

describe('Licence page: the appliance clock went back', () => {
  beforeEach(async () => {
    h.auth = { isAdmin: true, isSuperadmin: true, canAuditRead: true, canPolicyEdit: false }
    h.clock = { ...h.clock, behind_seconds: 1200, rolled_back: true }
    h.get.mockReset()
    h.post.mockReset()
    h.get.mockImplementation(async (url) => {
      if (url === '/admin/license/status') return { data: STATUS }
      if (url === '/admin/license/clock') return { data: h.clock }
      return { data: {} }
    })
    h.post.mockResolvedValue({ data: { status: 'reset', previous: 1797793642, new: 1797792442 } })
    await i18n.changeLanguage('en-US')
  })

  afterEach(async () => {
    document.body.innerHTML = ''
    await i18n.changeLanguage('en-US')
  })

  it('says how much licence time was lost and that a superadmin can give it back (en)', async () => {
    const { container, cleanup } = await renderPanel()
    const text = container.textContent || ''
    expect(h.get).toHaveBeenCalledWith('/admin/license/clock')
    expect(text).toContain('The appliance clock went back')
    expect(text).toContain(`Licence time lost: ${minutes('en-US', 20)}`)
    expect(text).toContain('Nothing was switched off')
    expect(text).toMatch(/superadmin can give this time back/i)
    cleanup()
  })

  it('shows the same notice in French', async () => {
    await i18n.changeLanguage('fr-FR')
    const { container, cleanup } = await renderPanel()
    const text = container.textContent || ''
    expect(text).toContain("L'horloge de l'appliance a reculé")
    expect(text).toContain(`Temps de licence perdu : ${minutes('fr-FR', 20)}`)
    expect(text).toMatch(/super admin peut rendre ce temps/i)
    cleanup()
  })

  it('shows the same notice in Arabic', async () => {
    await i18n.changeLanguage('ar-SA')
    const { container, cleanup } = await renderPanel()
    const text = container.textContent || ''
    expect(text).toContain('رجعت ساعة الجهاز إلى الوراء')
    expect(text).toContain(`وقت الترخيص المفقود: ${minutes('ar-SA', 20)}`)
    // superadmin = «مسؤول أعلى» (CTO term list; slice 14 ruled text)
    expect(text).toContain('المسؤول الأعلى')
    cleanup()
  })

  it('shows no notice when the clocks agree', async () => {
    h.clock = { ...h.clock, behind_seconds: 0, rolled_back: false }
    const { container, cleanup } = await renderPanel()
    expect(container.textContent || '').not.toContain('The appliance clock went back')
    expect(buttonByText(/Reset licence clock/i, container)).toBeUndefined()
    cleanup()
  })

  it('offers no reset button to an admin who is not a superadmin', async () => {
    h.auth = { isAdmin: true, isSuperadmin: false, canAuditRead: true, canPolicyEdit: false }
    const { container, cleanup } = await renderPanel()
    expect(container.textContent || '').toContain('The appliance clock went back')
    expect(buttonByText(/Reset licence clock/i, container)).toBeUndefined()
    cleanup()
  })

  it('superadmin reset: the confirmation names the time, needs a reason, then calls the audited endpoint', async () => {
    const { container, cleanup } = await renderPanel()
    const open = buttonByText(/Reset licence clock/i, container)
    expect(open).toBeTruthy()
    act(() => open.click())

    const dialog = document.querySelector('[role="alertdialog"]')
    expect(dialog).toBeTruthy()
    const lost = minutes('en-US', 20)
    expect(dialog.textContent).toContain(`Give back ${lost} of licence time?`)
    expect(dialog.textContent).toMatch(/Admin changes/)

    const confirm = buttonByText(new RegExp(`^Give back ${lost}$`), dialog)
    expect(confirm).toBeTruthy()
    expect(confirm.disabled).toBe(true) // no reason yet
    const reason = dialog.querySelector('input')
    setInputValue(reason, 'ntp')
    expect(confirm.disabled).toBe(true) // too short for the audit trail
    setInputValue(reason, 'chrony corrected a clock that ran 20 min ahead')
    expect(confirm.disabled).toBe(false)
    expect(h.post).not.toHaveBeenCalled()

    await act(async () => {
      confirm.click()
    })
    await settle()
    expect(h.post).toHaveBeenCalledTimes(1)
    expect(h.post).toHaveBeenCalledWith('/admin/license/clock/reset', {
      reason: 'chrony corrected a clock that ran 20 min ahead',
      via: 'console', // round 3: the bell row and the chat notice say which path the reset came through
    })
    expect(container.textContent || '').toContain(`${lost} of licence time given back`)
    cleanup()
  })
})

// Round 3 (CTO 2026-12-20): a licence is on the box but no copy of the licence clock can be read
// (Redis, the licence folder, the database). The server fails closed (status UNVERIFIED); the page
// says so in plain words, in en / fr / ar, and never calls the licence invalid or expired.
describe('Licence page: the licence cannot be verified right now', () => {
  beforeEach(async () => {
    h.auth = { isAdmin: true, isSuperadmin: true, canAuditRead: true, canPolicyEdit: false }
    h.clock = { ...h.clock, behind_seconds: 0, rolled_back: false }
    h.get.mockReset()
    h.post.mockReset()
    h.get.mockImplementation(async (url) => {
      if (url === '/admin/license/status') {
        return { data: { ...STATUS, status: 'UNVERIFIED', message: 'The licence cannot be verified right now.' } }
      }
      if (url === '/admin/license/clock') return { data: h.clock }
      return { data: {} }
    })
    await i18n.changeLanguage('en-US')
  })

  afterEach(async () => {
    document.body.innerHTML = ''
    await i18n.changeLanguage('en-US')
  })

  it('says it in plain words, with what to check and who can start the clock again (en)', async () => {
    const { container, cleanup } = await renderPanel()
    const notice = container.querySelector('[data-testid="licence-unverified-notice"]')
    expect(notice).toBeTruthy()
    const text = notice.textContent || ''
    expect(text).toContain('Licence cannot be verified right now')
    expect(text).toMatch(/licensed features are off/i)
    // CTO slice-14 terms (Q-1): the Health page is "Service status"; round 3 uses its menu path.
    expect(text).toContain('System › Service status')
    expect(text).toContain('swg-admin license clock-reset')
    expect(text).not.toMatch(/invalid|tampered|expired/i)
    cleanup()
  })

  it('says it in French', async () => {
    await i18n.changeLanguage('fr-FR')
    const { container, cleanup } = await renderPanel()
    const notice = container.querySelector('[data-testid="licence-unverified-notice"]')
    expect(notice).toBeTruthy()
    expect(notice.textContent).toContain('Impossible de vérifier la licence pour le moment')
    expect(notice.textContent).toContain('swg-admin license clock-reset')
    cleanup()
  })

  it('says it in Arabic', async () => {
    await i18n.changeLanguage('ar-SA')
    const { container, cleanup } = await renderPanel()
    const notice = container.querySelector('[data-testid="licence-unverified-notice"]')
    expect(notice).toBeTruthy()
    expect(notice.textContent).toContain('لا يمكن التحقق من الترخيص الآن')
    expect(notice.textContent).toContain('swg-admin license clock-reset')
    cleanup()
  })

  it('shows no such notice for a licence that can be verified', async () => {
    h.get.mockImplementation(async (url) => {
      if (url === '/admin/license/status') return { data: STATUS }
      if (url === '/admin/license/clock') return { data: h.clock }
      return { data: {} }
    })
    const { container, cleanup } = await renderPanel()
    expect(container.querySelector('[data-testid="licence-unverified-notice"]')).toBeNull()
    cleanup()
  })
})
