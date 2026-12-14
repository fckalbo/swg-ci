// @vitest-environment happy-dom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it } from 'vitest'
import '@/i18n/index.js'
import SetupScreenshotHarness from './SetupScreenshotHarness.jsx'

describe('SetupScreenshotHarness', () => {
  afterEach(() => {
    document.documentElement.classList.remove('dark')
    document.documentElement.setAttribute('dir', 'ltr')
    document.body.innerHTML = ''
  })

  it.each([
    { theme: 'light', locale: 'en-US' },
    { theme: 'dark', locale: 'en-US' },
    { theme: 'light', locale: 'ar-SA' },
  ])('renders mocked harness for $theme / $locale', ({ theme, locale }) => {
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)
    const qc = new QueryClient()
    act(() => {
      root.render(
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <SetupScreenshotHarness theme={theme} locale={locale} />
          </MemoryRouter>
        </QueryClientProvider>,
      )
    })
    const el = container.querySelector('[data-testid="setup-screenshot-harness"]')
    expect(el?.getAttribute('data-theme')).toBe(theme)
    expect(el?.getAttribute('data-locale')).toBe(locale)
    if (theme === 'dark') expect(document.documentElement.classList.contains('dark')).toBe(true)
    if (locale === 'ar-SA') expect(document.documentElement.getAttribute('dir')).toBe('rtl')
    act(() => root.unmount())
  })
})
