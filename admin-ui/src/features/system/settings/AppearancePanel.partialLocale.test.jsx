// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'

vi.mock('@/components/ksar/ToastProvider.jsx', () => ({
  useToast: () => () => {},
}))

vi.mock('../lib/SettingsLeaveGuard.jsx', () => ({
  SettingsLeaveGuard: () => null,
}))

vi.mock('next-themes', () => ({
  useTheme: () => ({ setTheme: () => {} }),
}))

const apiMock = vi.hoisted(() => ({
  get: vi.fn(() =>
    Promise.resolve({
      data: {
        preferences: {
          theme: 'light',
          locale: 'en-US',
          dashboard_refresh_sec: 30,
          metric_cards: {},
        },
      },
    }),
  ),
  put: vi.fn(() => Promise.resolve({ data: { preferences: { locale: 'fr-FR' } } })),
}))

vi.mock('@/shared/lib/api.js', () => ({
  api: apiMock,
}))

/** Native select stand-in so language onValueChange is exercisable in happy-dom. */
vi.mock('@/components/ui/select', () => {
  function Select({ value, onValueChange, children }) {
    return (
      <div data-testid="mock-select" data-value={value}>
        {children}
        <select
          aria-label="mock-select-control"
          value={value}
          onChange={(e) => onValueChange?.(e.target.value)}
        >
          <option value="en-US">en</option>
          <option value="fr-FR">fr</option>
          <option value="de-DE">de</option>
        </select>
      </div>
    )
  }
  const passthrough = ({ children }) => <>{children}</>
  return {
    Select,
    SelectTrigger: ({ children, ...props }) => <button type="button" {...props}>{children}</button>,
    SelectValue: () => null,
    SelectContent: passthrough,
    SelectItem: ({ children }) => <span>{children}</span>,
  }
})

const { default: AppearancePanel } = await import('./AppearancePanel.jsx')

describe('AppearancePanel language picker (F-051, P3)', () => {
  let host
  let root

  beforeEach(() => {
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
    apiMock.put.mockClear()
  })

  afterEach(() => {
    act(() => root.unmount())
    host.remove()
  })

  it('labels partial languages with the Y11 note', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <AppearancePanel embedded />
        </QueryClientProvider>,
      )
    })
    for (let i = 0; i < 15; i++) {
      await act(async () => {
        await new Promise((r) => setTimeout(r, 20))
      })
      if ((host.textContent || '').length > 40) break
    }

    const blob = host.textContent || ''
    expect(blob).toMatch(/Partial:/i)
    expect(blob).toMatch(/English.*French.*Arabic/i)
    expect(blob).not.toMatch(/sidecar/i)
  })

  it('saves locale preference on language change (same as header switcher)', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <AppearancePanel embedded />
        </QueryClientProvider>,
      )
    })
    for (let i = 0; i < 15; i++) {
      await act(async () => {
        await new Promise((r) => setTimeout(r, 20))
      })
      if (host.querySelector('select')) break
    }

    const languageTrigger = [...host.querySelectorAll('button')].find((el) =>
      /language|langue|لغة/i.test(el.getAttribute('aria-label') || ''),
    )
    expect(languageTrigger).toBeTruthy()
    const languageSelect = languageTrigger.closest('[data-testid="mock-select"]')?.querySelector('select')
    expect(languageSelect).toBeTruthy()
    await act(async () => {
      languageSelect.value = 'fr-FR'
      languageSelect.dispatchEvent(new Event('change', { bubbles: true }))
    })
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })
    const localePuts = apiMock.put.mock.calls.filter(
      (c) => c[0] === '/api/user/preferences' && c[1] && typeof c[1] === 'object' && 'locale' in c[1],
    )
    expect(localePuts.length).toBeGreaterThan(0)
    expect(localePuts[0][1].locale).toBe('fr-FR')
  })

  it('has no metric-card toggles and never sends metric_cards (W8C-2, spec §5.2-2)', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    await act(async () => {
      root.render(
        <QueryClientProvider client={qc}>
          <AppearancePanel embedded />
        </QueryClientProvider>,
      )
    })
    for (let i = 0; i < 15; i++) {
      await act(async () => {
        await new Promise((r) => setTimeout(r, 20))
      })
      if (host.querySelector('select')) break
    }
    expect(host.querySelectorAll('input[type="checkbox"]').length).toBe(0)
    expect(host.textContent || '').not.toMatch(/total requests|block rate|active threats|rbi sessions/i)
    // The previous test may leave the app in French: match the label in en / fr / ar.
    const saveButton = [...host.querySelectorAll('button')].find((el) =>
      /save preferences|enregistrer les préférences|حفظ التفضيلات/i.test(el.textContent || ''),
    )
    expect(saveButton).toBeTruthy()
    await act(async () => {
      saveButton.click()
      await Promise.resolve()
    })
    const puts = apiMock.put.mock.calls.filter((c) => c[0] === '/api/user/preferences')
    expect(puts.length).toBeGreaterThan(0)
    for (const c of puts) expect(c[1]).not.toHaveProperty('metric_cards')
  })
})
