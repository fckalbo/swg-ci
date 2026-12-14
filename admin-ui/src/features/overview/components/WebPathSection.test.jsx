// @vitest-environment happy-dom
import { act, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it } from 'vitest'
import '@/i18n/index.js'
import { WebPathSection } from './WebPathSection.jsx'
import { WebPathDrawer } from './WebPathDrawer.jsx'

globalThis.IS_REACT_ACT_ENVIRONMENT = true

/** The overview wires the section and its drawer exactly like this (OverviewPage.jsx). */
function OverviewWiring({ components }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <WebPathSection components={components} onDetail={() => setOpen(true)} />
      <WebPathDrawer open={open} onClose={() => setOpen(false)} components={components} />
    </>
  )
}

const FULL = [
  { id: 'haproxy', status: 'healthy', detail: 'serving' },
  { id: 'envoy_a', status: 'healthy' },
  { id: 'envoy_b', status: 'unhealthy', detail: 'connection refused' },
  { id: 'sidecar', status: 'healthy' },
]

const renderErrors = []

function render(components) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container, {
    onUncaughtError: (error) => renderErrors.push(error),
    onCaughtError: (error) => renderErrors.push(error),
  })
  act(() => {
    root.render(<OverviewWiring components={components} />)
  })
  return { container, cleanup: () => act(() => root.unmount()) }
}

function gatewayDetailButton(container) {
  return [...container.querySelectorAll('button')].find((b) => (b.textContent || '').trim() === 'Gateway detail')
}

async function clickEl(el) {
  await act(async () => {
    el.click()
  })
}

describe('WebPathSection "Gateway detail" (F-092)', () => {
  afterEach(() => {
    renderErrors.length = 0
    document.body.innerHTML = ''
    document.body.style.overflow = ''
  })

  it.each([
    ['an empty list', []],
    ['no list at all', undefined],
    ['a null list', null],
    ['a full payload', FULL],
  ])('opens with %s, closes, and opens again', async (_label, components) => {
    const { container, cleanup } = render(components)
    const button = gatewayDetailButton(container)
    expect(button, 'Gateway detail button').toBeTruthy()

    await clickEl(button)
    expect(renderErrors.map((e) => e.message)).toEqual([])
    const dialog = document.querySelector('[role="dialog"]')
    expect(dialog, 'gateway drawer').toBeTruthy()
    expect(dialog.textContent).toContain('Gateways')
    expect(dialog.querySelectorAll('li.rounded-lg')).toHaveLength(3)

    await clickEl(document.querySelector('[role="dialog"] button[aria-label]'))
    expect(document.querySelector('[role="dialog"]')).toBeNull()

    await clickEl(gatewayDetailButton(container))
    expect(document.querySelector('[role="dialog"]')).toBeTruthy()
    expect(renderErrors.map((e) => e.message)).toEqual([])
    cleanup()
  })

  it('shows each gateway state from a full payload', async () => {
    const { container, cleanup } = render(FULL)
    await clickEl(gatewayDetailButton(container))
    const text = document.querySelector('[role="dialog"]').textContent
    expect(text).toContain('connection refused')
    expect(text).toMatch(/haproxy/)
    expect(text).toMatch(/envoy_b/)
    cleanup()
  })
})
