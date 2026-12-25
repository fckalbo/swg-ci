import { describe, expect, it } from 'vitest'
import { frPluralParity } from './frPluralParity.js'
import en from './locales/en-US/investigate.json'
import fr from './locales/fr-FR/investigate.json'
import ar from './locales/ar-SA/investigate.json'
import { isInvestigateLocaleValueAllowlisted } from './investigate-locale-allowlist.js'
import { findEnglishFragmentCopies } from './protect-locale-english-fragments.js'

const TOP_SECTIONS = ['activity', 'adminChanges', 'gate', 'verdict']

/** Keys added for Ksar Investigate cases screens (not legacy compliance copy). */
const CASES_OWNED = [
  'title',
  'subtitle',
  'tab.needs',
  'tab.closed',
  'tab.false',
  'personFilter',
  'personPlaceholder',
  'filterApply',
  'empty',
  'noIdentity',
  'loadError',
  'correlatorOff',
  'correlatorOffDetail',
  'listHonestyTitle',
  'listHonestyDetail',
  'piece',
  'summarySomeone',
  'summaryAuto',
  'summaryDefault',
  'back',
  'detailTitle',
  'scaffoldTitle',
  'scaffoldDetail',
  'openDataLeaks',
  'status',
  'statusInvestigatingAssignee',
  'statusInvestigatingNoAssignee',
  'takeCase',
  'falseAlarm',
  'falseAlarmTitle',
  'falseAlarmDetail',
  'falseAlarmReason',
  'falseAlarmConfirm',
  'falseAlarmSaved',
  'investigatingToast',
  'investigatingToastWebhook',
  'investigatingToastNoWebhook',
  'exporting',
  'export',
  'exportDone',
  'exportError',
  'falseAlarmError',
  'sourcesTitle',
  'sourcesHint',
  'sourcesEmpty',
  'timeline',
  'timelineEmpty',
  'tabSource',
]

function pickOwned(obj) {
  /** @type {Record<string, unknown>} */
  const out = {}
  for (const s of TOP_SECTIONS) if (obj[s]) out[s] = obj[s]
  if (obj.cases) {
    /** @type {Record<string, unknown>} */
    const cases = {}
    for (const key of CASES_OWNED) {
      if (key.includes('.')) {
        const [group, leaf] = key.split('.')
        if (obj.cases[group]?.[leaf] !== undefined) {
          cases[group] ??= {}
          cases[group][leaf] = obj.cases[group][leaf]
        }
      } else if (obj.cases[key] !== undefined) cases[key] = obj.cases[key]
    }
    out.cases = cases
  }
  return out
}

function flat(obj, prefix = '') {
  /** @type {Record<string, string>} */
  const out = {}
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = String(v)
  }
  return out
}

describe('investigate.json locale parity (Ksar Investigate screens)', () => {
  const enFlat = flat(pickOwned(en))
  const frFlat = flat(pickOwned(fr))
  const arFlat = flat(pickOwned(ar))

  it('has the same key set in en, fr, and ar for owned sections', () => {
    const enKeys = Object.keys(enFlat).sort()
    // fr-FR may add base_one + base_other where en's base holds {{count}} (CTO ruling W8 SLICE 14 ROUND 3 TESTS).
    expect(frPluralParity(enFlat, frFlat), 'fr-FR keys').toEqual({ missing: [], extra: [] })
    expect(Object.keys(arFlat).sort()).toEqual(enKeys)
  })

  it('fr-FR values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (frFlat[path] === enVal && !isInvestigateLocaleValueAllowlisted(path, enVal)) copies.push(path)
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA values must not copy en-US verbatim', () => {
    const copies = []
    for (const [path, enVal] of Object.entries(enFlat)) {
      if (arFlat[path] === enVal && !isInvestigateLocaleValueAllowlisted(path, enVal)) copies.push(path)
    }
    expect(copies, copies.slice(0, 20).join(', ')).toEqual([])
  })

  it('fr-FR must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, frFlat, isInvestigateLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })

  it('ar-SA must not embed 3+ consecutive English words from en-US', () => {
    const hits = findEnglishFragmentCopies(enFlat, arFlat, isInvestigateLocaleValueAllowlisted)
    expect(hits, hits.slice(0, 20).join(', ')).toEqual([])
  })
})
