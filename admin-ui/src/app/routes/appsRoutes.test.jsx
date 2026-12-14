// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { describe, expect, it } from 'vitest'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import AppsLegacyRedirect from './AppsLegacyRedirect.jsx'
import { appsRedirectTarget } from '@/features/apps/lib/redirects.js'

describe('apps legacy redirects', () => {
  it('lib maps every legacy path', () => {
    expect(appsRedirectTarget('/access/outside')).toBe('/apps/cloud')
    expect(appsRedirectTarget('/security/casb')).toBe('/apps/cloud-rules')
  })

  it('AppsLegacyRedirect navigates via MemoryRouter', () => {
    const router = createMemoryRouter(
      [
        { path: '/access/outside', element: <AppsLegacyRedirect /> },
        { path: '/apps/cloud', element: <div data-testid="cloud" /> },
      ],
      { initialEntries: ['/access/outside'] },
    )
    const el = document.createElement('div')
    document.body.appendChild(el)
    const root = createRoot(el)
    act(() => {
      root.render(<RouterProvider router={router} />)
    })
    expect(el.querySelector('[data-testid="cloud"]')).toBeTruthy()
    root.unmount()
  })
})
