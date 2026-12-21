import { describe, expect, it } from 'vitest'
import i18n from '@/i18n/index.js'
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

describe('buildAttentionItems inbox honesty (W8C P4)', () => {
  it('W8C P4: an inbox that answered available:false is "unreachable", never empty or 0', () => {
    for (const inbox of [
      { available: false, counts: null, items: [] },
      { available: false, counts: {}, items: [] },
    ]) {
      const items = buildAttentionItems({ inbox, t })
      const row = items.find((i) => i.id === 'alerts')
      expect(row, JSON.stringify(inbox)).toBeTruthy()
      expect(row.title).toContain('tileValue.unreachable')
      expect(row.title).not.toMatch(/\b0 open/)
      expect(row.to).toBe('/alerts')
    }
  })

  it('W8C P4: an inbox that answered with 0 open problems adds no row (measured empty)', () => {
    expect(buildAttentionItems({ inbox: { available: true, counts: {} }, t }).find((i) => i.id === 'alerts')).toBeUndefined()
  })

  it('W8C P4: the unreachable row reads in real words in en / fr / ar (overview namespace, like NeedsYouPanel)', () => {
    for (const [lang, word] of [['en-US', 'Unreachable'], ['fr-FR', 'Injoignable'], ['ar-SA', 'لا يمكن الوصول']]) {
      const row = buildAttentionItems({ inbox: { available: false }, t: i18n.getFixedT(lang, 'overview') })[0]
      expect(row.title, lang).toContain(word)
      expect(row.detail, lang).not.toContain('console.bell')
    }
  })
})
