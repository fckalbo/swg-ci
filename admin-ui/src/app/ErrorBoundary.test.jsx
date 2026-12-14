// @vitest-environment happy-dom
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { ErrorBoundary } from './ErrorBoundary.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

function Boom() {
  throw new Error('Minified React error #310; stack at y (Drawer-9cZBeCDh.js:1:2)')
}

describe('ErrorBoundary (fix round 2)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.restoreAllMocks()
  })

  it('shows a plain reload panel without a stack trace on screen', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)
    act(() =>
      root.render(
        <ErrorBoundary>
          <Boom />
        </ErrorBoundary>,
      ),
    )
    const text = container.textContent
    expect(text).toMatch(/something went wrong/i)
    expect(text).toMatch(/reload/i)
    expect(text).not.toContain('#310')
    expect(text).not.toContain('Drawer-9cZBeCDh')
    expect(text).not.toContain('stack at')
    expect(container.querySelector('pre')).toBeNull()
    act(() => root.unmount())
  })
})