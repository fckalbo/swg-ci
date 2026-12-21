// @vitest-environment happy-dom
import { afterEach, describe, expect, it } from 'vitest'
import '@/i18n/index.js'
import { mountForTest } from '@/shared/lib/mountForTest.jsx'
import TrendMini from './TrendMini.jsx'

afterEach(() => {
  document.body.innerHTML = ''
})

const H = 3600
const T0 = Date.UTC(2026, 11, 21, 0, 0, 0) / 1000

const series = [
  {
    id: 'allowed',
    label: 'Allowed',
    tone: 'neutral',
    points: [
      [T0, 10],
      [T0 + H, 12],
      [T0 + 2 * H, null],
      [T0 + 3 * H, null],
      [T0 + 4 * H, 9],
      [T0 + 5 * H, 11],
    ],
  },
  {
    id: 'blocked',
    label: 'Blocked',
    tone: 'block',
    points: [
      [T0, 1],
      [T0 + H, 0],
      [T0 + 2 * H, null],
      [T0 + 3 * H, null],
      [T0 + 4 * H, 2],
      [T0 + 5 * H, 0],
    ],
  },
]

describe('TrendMini (spec §3.9, §9)', () => {
  it('breaks the line at null points and never interpolates', async () => {
    const m = await mountForTest(
      <TrendMini series={series} gaps={[[T0 + 2 * H, T0 + 4 * H]]} bucketSeconds={H} ariaSummary="Allowed and blocked per hour" />,
    )
    const path = m.host.querySelector('path[data-series="allowed"]')
    // two separate runs → two "M" commands
    expect((path.getAttribute('d').match(/M/g) || []).length).toBe(2)
    await m.unmount()
  })

  it('labels the gap "No data HH:MM–HH:MM"', async () => {
    const m = await mountForTest(
      <TrendMini series={series} gaps={[[T0 + 2 * H, T0 + 4 * H]]} bucketSeconds={H} ariaSummary="x" timeZone="UTC" />,
    )
    expect(m.host.textContent).toContain('No data 02:00–04:00')
    await m.unmount()
  })

  it('is role=img with the summary, LTR plot, and a hidden data table', async () => {
    const m = await mountForTest(<TrendMini series={series} gaps={[]} bucketSeconds={H} ariaSummary="Allowed and blocked per hour" />)
    const svg = m.host.querySelector('svg')
    expect(svg.getAttribute('role')).toBe('img')
    expect(svg.getAttribute('aria-label')).toBe('Allowed and blocked per hour')
    expect(svg.getAttribute('dir')).toBe('ltr')
    const table = m.host.querySelector('table')
    expect(table.closest('.sr-only')).toBeTruthy()
    expect(table.querySelectorAll('tbody tr').length).toBe(6)
    // a null cell is written as "no data", never 0
    expect(table.textContent).toMatch(/no data/i)
    await m.unmount()
  })

  it('colours series by meaning tokens, never petrol', async () => {
    const m = await mountForTest(<TrendMini series={series} gaps={[]} bucketSeconds={H} ariaSummary="x" />)
    const html = m.host.innerHTML
    expect(html).not.toMatch(/petrol|chart-1/)
    expect(m.host.querySelector('path[data-series="blocked"]').getAttribute('class')).toMatch(/stroke-block/)
    await m.unmount()
  })
})
