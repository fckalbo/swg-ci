import { readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { NAV_SECTIONS } from '@/app/nav/index.js'

/**
 * W9 texts (ledger 2026-12-23 FINDING W9 TEXTS).
 *
 * 1. Founder ruling MARKETS (2026-12-22): privacy defaults are built for the strictest regime we may
 *    meet (EU GDPR + works councils), not for one country. No console text cites Morocco law 09-08,
 *    and the SIEM privacy hints name no country's law.
 * 2. The metrics-token dialog (People > Admins > API tokens) must point to a page that exists: the
 *    path it names is resolved against the nav sections, the Settings hub rows and the routes, and
 *    the page it lands on must be the one with the "Use HTTPS" switch.
 */

const SRC = join(dirname(fileURLToPath(import.meta.url)), '..')
const allModules = import.meta.glob('./locales/*/*.json', { eager: true })
const LANGS = ['en-US', 'fr-FR', 'ar-SA']

function flat(obj, prefix = '') {
  /** @type {Record<string, unknown>} */
  const out = {}
  if (!obj || typeof obj !== 'object') return out
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = v
  }
  return out
}

/** @returns {Record<string, Record<string, unknown>>} namespace -> flat values */
function bundle(lang) {
  /** @type {Record<string, Record<string, unknown>>} */
  const out = {}
  for (const [path, mod] of Object.entries(allModules)) {
    const m = path.match(/^\.\/locales\/([^/]+)\/([^/]+)\.json$/)
    if (!m || m[1] !== lang) continue
    out[m[2]] = flat(/** @type {{ default: object }} */ (mod).default)
  }
  return out
}

/** Resolve "ns:key" or a bare key the way the console does (common first, then any namespace). */
function tr(lang, key) {
  const b = bundle(lang)
  const [ns, k] = key.includes(':') ? key.split(':') : [null, key]
  if (ns) return b[ns]?.[k]
  if (typeof b.common?.[k] === 'string') return b.common[k]
  for (const vals of Object.values(b)) if (typeof vals[k] === 'string') return vals[k]
  return undefined
}

function walk(dir, acc = []) {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue
    const full = join(dir, name)
    if (statSync(full).isDirectory()) walk(full, acc)
    else if (/\.jsx?$/.test(name) && !/\.test\./.test(name)) acc.push(full)
  }
  return acc
}

const SOURCES = walk(SRC).map((file) => ({ file, text: readFileSync(file, 'utf8') }))
const ROUTE_SOURCES = SOURCES.filter((s) => s.file.includes(`${join('app', 'routes')}`))

describe('MARKETS: no console text cites Moroccan law (founder ruling 2026-12-22)', () => {
  const MOROCCO = /morocc|maroc|marruec|marokk|المغرب|مغربي|モロッコ|摩洛哥/i
  const LEGAL = /\blaw\b|\bloi\b|\bley\b|\blei\b|gesetz|قانون|法/i

  const rows = []
  for (const [path, mod] of Object.entries(allModules)) {
    for (const [key, value] of Object.entries(flat(/** @type {{ default: object }} */ (mod).default))) {
      if (typeof value === 'string') rows.push([path, key, value])
    }
  }

  it('scans every locale file', () => {
    expect(rows.length).toBeGreaterThan(1000)
  })

  it('no value mentions law 09-08 or Morocco in a legal sense', () => {
    const bad = rows
      .filter(([, , v]) => /09-08/.test(v) || (MOROCCO.test(v) && LEGAL.test(v)))
      .map(([p, k]) => `${p} ${k}`)
    expect(bad).toEqual([])
  })

  it.each(LANGS)('%s SIEM privacy hints name no country law and send the reader to the privacy officer', (lang) => {
    const officer = {
      'en-US': /privacy officer/,
      'fr-FR': /délégué à la protection des données/,
      'ar-SA': /مسؤول حماية البيانات/,
    }[lang]
    for (const key of ['privacyUserCodeHint', 'privacyNoUrlPathHint', 'privacyBlocksOnlyHint']) {
      const hint = tr(lang, `reports:siem.${key}`)
      expect(typeof hint, key).toBe('string')
      // A numbered national law (09-08, 18-07, ...) or a country's law by name.
      expect(hint, key).not.toMatch(/\b\d{2}-\d{2}\b/)
      expect(hint, key).not.toMatch(/morocc|maroc|المغرب|مغربي|alger|الجزائر/i)
      expect(hint, key).toMatch(officer)
    }
  })
})

/** Valid "A > B" and "A > B > C" paths per locale, each with the route it lands on. */
function navPaths(lang) {
  const hub = SOURCES.find((s) => basename(s.file) === 'SettingsHubPage.jsx')
  /** @type {{ to: string, labelKey: string }[]} */
  const hubRows = []
  for (const m of hub.text.matchAll(/<HubRow\s+to="([^"]+)"\s+title=\{t\('([^']+)'/g)) {
    hubRows.push({ to: m[1], labelKey: m[2] })
  }
  /** @type {{ labels: string[], to: string }[]} */
  const out = []
  for (const section of NAV_SECTIONS) {
    const s = tr(lang, section.labelKey)
    for (const item of section.items) {
      const i = tr(lang, item.labelKey)
      out.push({ labels: [s, i], to: item.to })
      if (item.to === '/settings') {
        for (const row of hubRows) out.push({ labels: [s, i, tr(lang, `system:${row.labelKey}`)], to: row.to })
      }
    }
  }
  return out
}

/** Component name mounted on a route path, from app/routes/*.jsx. */
function routeElement(path) {
  for (const { text } of ROUTE_SOURCES) {
    const m = text.match(new RegExp(`path="${path.replace(/[/\\^$.*+?()[\]{}|-]/g, '\\$&')}"\\s+element=\\{<(\\w+)`))
    if (m) return m[1]
  }
  return null
}

/** Pages that render the "Use HTTPS" switch (directly or through an imported panel). */
function httpsSwitchPages() {
  const direct = SOURCES.filter((s) => s.text.includes("t('settingsRemote.httpsApply')"))
  const names = new Set(direct.map((s) => basename(s.file).replace(/\.jsx?$/, '')))
  for (const s of SOURCES) {
    for (const n of [...names]) {
      if (new RegExp(`import\\s+${n}\\s+from`).test(s.text)) names.add(basename(s.file).replace(/\.jsx?$/, ''))
    }
  }
  return names
}

describe('Metrics-token dialog points to a page that exists (W9-2 people.json pullNeedsHttps)', () => {
  it('the HTTPS switch lives on a routed page', () => {
    expect(httpsSwitchPages().size).toBeGreaterThan(0)
  })

  it.each(LANGS)('%s names a nav path that resolves to the page with the HTTPS switch', (lang) => {
    const hint = tr(lang, 'people:apiTokens.metrics.pullNeedsHttps')
    expect(typeof hint).toBe('string')
    const separators = (hint.match(/\s[>›]\s/g) || []).length
    expect(separators, 'the hint names a page path').toBeGreaterThan(0)
    const found = navPaths(lang)
      .filter((p) => p.labels.every((l) => typeof l === 'string' && l))
      .filter((p) => hint.includes(p.labels.join(' > ')) || hint.includes(p.labels.join(' › ')))
      .sort((a, b) => b.labels.length - a.labels.length)[0]
    expect(found, `no nav path in: ${hint}`).toBeTruthy()
    // Every separator in the hint belongs to the resolved path (no unresolved trailing segment).
    expect(found.labels.length - 1).toBe(separators)
    const element = routeElement(found.to)
    expect(element, `no route for ${found.to}`).toBeTruthy()
    expect([...httpsSwitchPages()]).toContain(element)
  })
})
