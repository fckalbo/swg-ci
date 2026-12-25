import { describe, expect, it } from 'vitest'
import i18n from '@/i18n/index.js'

// RULING (CTO) W8-NAV-FALLBACK-LABEL: a nav item's fallback label (shown when its key is missing)
// must be its en-US label, so a missing key never shows an old page name ("Health", "Access requests").
const navModules = import.meta.glob(['./*.js', '!./*.test.js'], { eager: true })

/** Every { labelKey, fallback } object reachable from the nav modules' exports. */
export function navLabels(modules) {
  /** @type {Map<string, { labelKey: string, fallback: string }>} */
  const found = new Map()
  const seen = new Set()
  const walk = (v) => {
    if (!v || typeof v !== 'object' || seen.has(v)) return
    seen.add(v)
    if (typeof v.labelKey === 'string' && typeof v.fallback === 'string') {
      found.set(`${v.labelKey}|${v.fallback}`, { labelKey: v.labelKey, fallback: v.fallback })
    }
    for (const child of Array.isArray(v) ? v : Object.values(v)) walk(child)
  }
  for (const mod of Object.values(modules)) walk(mod)
  return [...found.values()]
}

/** Problems: a fallback that is not the en label of its key, or a key with no en label. */
export function fallbackProblems(labels, enLabel) {
  /** @type {string[]} */
  const out = []
  for (const { labelKey, fallback } of labels) {
    const en = enLabel(labelKey)
    if (en === undefined) out.push(`${labelKey}: no en-US label`)
    else if (en !== fallback) out.push(`${labelKey}: fallback "${fallback}" is not en "${en}"`)
  }
  return out.sort()
}

const enLabel = (labelKey) => {
  // the merged tree holds every namespace (common nav2.*, ai.json's ai.nav.*)
  const v = i18n.getResource('en-US', 'translation', labelKey)
  return typeof v === 'string' ? v : undefined
}

describe('nav fallback labels match en-US', () => {
  const labels = navLabels(navModules)

  it('finds the rail sections and their items', () => {
    const keys = new Set(labels.map((l) => l.labelKey))
    for (const k of ['nav2.system', 'nav2.status', 'nav2.accessRequests', 'nav2.admins', 'nav2.intel']) {
      expect(keys.has(k), k).toBe(true)
    }
    expect(labels.length).toBeGreaterThan(30)
  })

  it('every fallback is the en-US label of its key', () => {
    expect(fallbackProblems(labels, enLabel)).toEqual([])
  })

  it('fails on an old name or a missing key (proof the check can fail)', () => {
    expect(fallbackProblems([{ labelKey: 'nav2.status', fallback: 'Health' }], enLabel)).toEqual([
      'nav2.status: fallback "Health" is not en "Service status"',
    ])
    expect(fallbackProblems([{ labelKey: 'nav2.noSuchPage', fallback: 'X' }], enLabel)).toEqual([
      'nav2.noSuchPage: no en-US label',
    ])
    const planted = { section: { labelKey: 'nav2.accessRequests', fallback: 'Access requests', items: [] } }
    expect(fallbackProblems(navLabels({ planted }), enLabel)).toHaveLength(1)
  })
})
