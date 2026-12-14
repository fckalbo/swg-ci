// @vitest-environment happy-dom
import { act, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import '@/i18n/index.js'
import { SectionBoundary } from './SectionBoundary.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

function Boom({ when }) {
  if (when) throw new Error('Minified React error #310; stack at y (Drawer-9cZBeCDh.js:1:2)')
  return <p>widget ok</p>
}

function Page() {
  const [broken, setBroken] = useState(true)
  return (
    <div>
      <h1>Page title</h1>
      <SectionBoundary label="Web path">
        <Boom when={broken} />
      </SectionBoundary>
      <p>sibling section</p>
      <button type="button" onClick={() => setBroken(false)}>
        repair
      </button>
    </div>
  )
}

describe('SectionBoundary (F-092)', () => {
  afterEach(() => {
    document.body.innerHTML = ''
    vi.restoreAllMocks()
  })

  it('keeps the rest of the page when one section throws, with no stack trace on screen', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const uncaught = []
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container, { onUncaughtError: (e) => uncaught.push(e) })
    act(() => root.render(<Page />))
    const text = container.textContent
    expect(uncaught).toEqual([])
    expect(text).toContain('Page title')
    expect(text).toContain('sibling section')
    expect(text).toContain('Web path')
    expect(text).toMatch(/could not be shown/i)
    expect(text).not.toContain('#310')
    expect(text).not.toContain('Drawer-9cZBeCDh')
    act(() => root.unmount())
  })

  it('"Try again" re-renders the section', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)
    act(() => root.render(<Page />))
    await act(async () => {
      ;[...container.querySelectorAll('button')].find((b) => b.textContent === 'repair').click()
    })
    await act(async () => {
      ;[...container.querySelectorAll('button')].find((b) => b.textContent === 'Try again').click()
    })
    expect(container.textContent).toContain('widget ok')
    act(() => root.unmount())
  })
})
