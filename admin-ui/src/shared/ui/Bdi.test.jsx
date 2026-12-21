// @vitest-environment happy-dom
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { Bdi, formatNumber, formatPercent, formatTime } from './Bdi.jsx'

describe('Bdi and locale numbers (spec §7, §9 RTL)', () => {
  it('wraps LTR values (IPs, codes, numbers with units) in <bdi dir="ltr">', () => {
    expect(renderToStaticMarkup(<Bdi ltr>192.0.2.10</Bdi>)).toBe('<bdi dir="ltr">192.0.2.10</bdi>')
    expect(renderToStaticMarkup(<Bdi>Sara</Bdi>)).toBe('<bdi>Sara</bdi>')
  })

  it('formats Arabic numbers with Latin digits', () => {
    expect(formatNumber(182410, 'ar-SA')).toMatch(/^[0-9.,\u066C\u00A0\u202F]+$/)
    expect(formatNumber(182410, 'ar-SA')).toMatch(/182/)
  })

  it('isolates the Arabic percent so "93 %" never splits from its number', () => {
    const html = renderToStaticMarkup(<p dir="rtl">نسبة <Bdi ltr>{formatPercent(0.93, 'ar-SA')}</Bdi></p>)
    // ar-SA formats with the Arabic percent sign (U+066A); either sign must sit inside the same <bdi>.
    expect(html).toMatch(/<bdi dir="ltr">[^<]*93[^<]*[%\u066A][^<]*<\/bdi>/)
  })

  it('formats times as HH:MM with Latin digits in every locale', () => {
    expect(formatTime('2026-12-21T14:05:00Z', 'ar-SA', 'UTC')).toBe('14:05')
    expect(formatTime('2026-12-21T14:05:00Z', 'fr-FR', 'UTC')).toBe('14:05')
    expect(formatTime(null, 'en-US')).toBe('')
  })
})
