import { describe, expect, it } from 'vitest'
import { buildAttentionItems } from './attentionItems.js'
import { certAttentionDays } from './certAttentionDays.js'

const t = (key, opts) => {
  if (key === 'needsYou.appealsTitle') return `${opts?.count} waiting`
  if (key === 'needsYou.certTitle') return `expires in ${opts?.days} days`
  if (key === 'needsYou.certExpiredTitle') return `expired ${opts?.days} days ago`
  if (key === 'needsYou.alertsTitle') return `${opts?.count} open`
  if (key === 'needsYou.licenceTitle') return `${opts?.used} of ${opts?.max}`
  return key
}

describe('buildAttentionItems', () => {
  it('sends licence pressure to Settings › Licence', () => {
    const items = buildAttentionItems({
      licenseSeats: { active: 19, max: 20 },
      t,
    })
    expect(items.find((i) => i.id === 'licence')?.to).toBe('/settings/licence')
  })

  it('omits appeals when count is zero', () => {
    const items = buildAttentionItems({ appealsPending: 0, t })
    expect(items.find((i) => i.id === 'appeals')).toBeUndefined()
  })

  it('sorts critical expired certificate before info appeals', () => {
    const items = buildAttentionItems({
      certDaysLeft: -2,
      appealsPending: 2,
      t,
    })
    expect(items[0].id).toBe('certificate')
    expect(items[0].title).toContain('expired')
  })
})

describe('certAttentionDays', () => {
  it('floors days and picks the most urgent of leaf and ca', () => {
    expect(certAttentionDays({ leaf: { days_left: 6.9 }, ca: { days_left: 100 } })).toBe(6)
    expect(certAttentionDays({ leaf: { days_left: 3 }, ca: { days_left: -1 } })).toBe(-1)
  })
})
