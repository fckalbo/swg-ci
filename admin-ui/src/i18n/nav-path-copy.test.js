import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { NAV_SECTIONS } from '@/app/nav/index.js'
import i18n from './index.js'
import { NAV_PATH_COPY } from './navPathCopy.js'

// CTO ruling W8 SLICE 14 ROUND 3 (Q-A, Q-1): copy that names a page by its menu path uses
// the exact menu labels joined by " › ", starts at a rail section, and points at a page
// that renders. No "planned" escape: a path to a page that does not exist fails.
const SRC = path.join(import.meta.dirname, '..')
const LOCALES = ['en-US', 'fr-FR', 'ar-SA']
const SEP = ' › '
const OLD_SEPARATORS = [' → ', ' > ', '→']

function walk(dir) {
  /** @type {string[]} */
  const out = []
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name)
    if (ent.isDirectory()) out.push(...walk(p))
    else if (/\.jsx?$/.test(ent.name) && !/\.test\.jsx?$/.test(ent.name)) out.push(p)
  }
  return out
}

const routeFiles = fs.readdirSync(path.join(SRC, 'app/routes')).filter((f) => f.endsWith('.jsx') && !f.includes('.test.'))
const ROUTES = new Set(
  routeFiles.flatMap((f) => [...fs.readFileSync(path.join(SRC, 'app/routes', f), 'utf8').matchAll(/path="([^"]+)"/g)].map((m) => m[1])),
)

const hubText = fs.readFileSync(path.join(SRC, 'features/system/settings/SettingsHubPage.jsx'), 'utf8')
/** settings hub row title key (system ns) → the route it opens */
const HUB_ROWS = Object.fromEntries(
  [...hubText.matchAll(/to="([^"]+)"\s*\n\s*title=\{t\('(settingsHub\.\w+)'/g)].map((m) => [`system.${m[2]}`, m[1]]),
)

/** tab label key (without ns) → { id, first } from every `{ id: 'x', label: t('key') }` tab list */
const TABS = {}
for (const file of walk(path.join(SRC, 'features'))) {
  const text = fs.readFileSync(file, 'utf8')
  const found = [...text.matchAll(/\{\s*id:\s*'([\w-]+)',\s*label:\s*t\('([\w.]+)'\)/g)]
  found.forEach((m, i) => {
    TABS[m[2]] = { id: m[1], first: i === 0 }
  })
}

/** Raw value in one locale, no fallback to English. */
function raw(loc, fullKey) {
  const [ns, ...rest] = fullKey.split('.')
  const v = i18n.getResource(loc, ns, rest.join('.'))
  return typeof v === 'string' ? v : undefined
}

/**
 * Problems for one copy key in one locale.
 * @param {string} value the copy as shipped
 * @param {{ route?: string, segments?: Record<string, string[] | null>, external?: boolean }} entry
 * @param {string} loc
 * @param {(loc: string, key: string) => string | undefined} label
 * @param {Set<string>} routes
 */
export function pathProblems(value, entry, loc, label, routes) {
  /** @type {string[]} */
  const out = []
  if (value === undefined) return ['copy key missing']
  for (const s of OLD_SEPARATORS) if (value.includes(s)) out.push(`old separator "${s.trim()}"`)
  if (entry.external) {
    if (!value.includes(SEP)) out.push('external path without " › "')
    return out
  }
  const segs = entry.segments?.[loc]
  if (segs === null) return out
  if (!segs || segs.length < 2) return [...out, 'no segments']
  const labels = segs.map((k) => label(loc, k))
  if (labels.some((l) => l === undefined)) out.push(`label missing: ${segs.filter((_, i) => labels[i] === undefined).join(', ')}`)
  else if (!value.includes(labels.join(SEP))) out.push(`does not contain "${labels.join(SEP)}"`)
  const routePath = (entry.route || '').split('?')[0]
  if (!routes.has(routePath)) out.push(`route ${routePath} does not render`)
  return out
}

/** Rail checks: first segment a section, second an item of it, third a hub row or a tab. */
function railProblems(entry) {
  /** @type {string[]} */
  const out = []
  const segs = entry.segments['en-US'] || entry.segments['ar-SA']
  for (const loc of LOCALES) {
    const s = entry.segments[loc]
    if (s && JSON.stringify(s) !== JSON.stringify(segs)) out.push(`${loc} segments differ from en-US`)
  }
  const [routePath, query = ''] = entry.route.split('?')
  const section = NAV_SECTIONS.find((sec) => `common.${sec.labelKey}` === segs[0])
  if (!section) return [...out, `${segs[0]} is not a rail section`]
  const item = section.items.find((it) => `common.${it.labelKey}` === segs[1])
  if (!item) return [...out, `${segs[1]} is not an item of ${segs[0]}`]
  if (!(routePath === item.to || routePath.startsWith(`${item.to}/`))) out.push(`${entry.route} is not under ${item.to}`)
  if (segs.length > 2) {
    const third = segs[2]
    const tab = TABS[third.split('.').slice(1).join('.')]
    if (HUB_ROWS[third]) {
      if (HUB_ROWS[third] !== routePath) out.push(`hub row ${third} opens ${HUB_ROWS[third]}, not ${routePath}`)
    } else if (tab) {
      const wanted = new URLSearchParams(query).get('tab')
      if (wanted ? wanted !== tab.id : !tab.first) out.push(`tab ${third} needs ?tab=${tab.id}`)
    } else out.push(`${third} is neither a settings hub row nor a tab`)
  }
  if (segs.length > 3) out.push('more than three segments')
  return out
}

describe('copy that names a page by its menu path', () => {
  const entries = Object.entries(NAV_PATH_COPY)

  it('reads the route table, the hub rows and the tabs', () => {
    expect(entries.length).toBeGreaterThanOrEqual(30)
    expect(ROUTES.has('/settings/licence')).toBe(true)
    expect(HUB_ROWS['system.settingsHub.licenceTitle']).toBe('/settings/licence')
    expect(TABS['network.tabs.client']?.id).toBe('client')
  })

  it.each(entries.flatMap(([key, entry]) => LOCALES.map((loc) => [key, loc, entry])))(
    '%s (%s): exact labels, " › ", a page that renders',
    (key, loc, entry) => {
      expect(pathProblems(raw(loc, key), entry, loc, raw, ROUTES)).toEqual([])
    },
  )

  it.each(entries.filter(([, e]) => !e.external))('%s starts at a rail section', (_key, entry) => {
    expect(railProblems(entry)).toEqual([])
  })

  it('fails on a wrong separator, order, label or route (proof the check can fail)', () => {
    const entry = { route: '/settings/licence', segments: { 'en-US': ['common.nav2.system', 'common.nav2.settings'] } }
    const good = 'Open System › Settings.'
    expect(pathProblems(good, entry, 'en-US', raw, ROUTES)).toEqual([])
    expect(pathProblems('Open System → Settings.', entry, 'en-US', raw, ROUTES).length).toBeGreaterThan(0)
    expect(pathProblems('Open Settings › System.', entry, 'en-US', raw, ROUTES).length).toBeGreaterThan(0)
    expect(pathProblems(good, { ...entry, route: '/settings/group-rules' }, 'en-US', raw, ROUTES)).toEqual([
      'route /settings/group-rules does not render',
    ])
    expect(pathProblems('Grafana → Loki', { external: true }, 'en-US', raw, ROUTES).length).toBeGreaterThan(0)
    expect(railProblems({ route: '/admins', segments: { 'en-US': ['common.nav2.system', 'common.nav2.admins'] } })).toEqual([
      'common.nav2.admins is not an item of common.nav2.system',
    ])
  })
})
