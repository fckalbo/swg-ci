import { describe, expect, it } from 'vitest'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import HonestyBadge from './HonestyBadge.jsx'

describe('HonestyBadge', () => {
  it('renders detect-only honesty copy without claiming protected', () => {
    const html = renderToStaticMarkup(
      createElement(HonestyBadge, {
        tone: 'warn',
        title: 'Detect-only — events are logged; blocking is not enabled.',
        detail: 'SCAN_FAIL_MODE=detect_only',
      }),
    )
    expect(html).toContain('Detect-only')
    expect(html.toLowerCase()).not.toContain('fully secure')
    expect(html.toLowerCase()).not.toContain('protected')
  })
})
