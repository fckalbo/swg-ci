import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

/**
 * W9 texts round 2 (B-173; ledger RULING (CTO) LAB G, RULING (FOUNDER) LAB G, BOOK NAMING, BOOK
 * ANSWERS (h)).
 *
 * The console never names a chat, paging, mail or sign-in provider as supported until it has
 * passed Lab G. W9 does not test Slack, Teams, Telegram, Google Chat, Microsoft 365, Entra ID or
 * Google. (Okta, ADFS and PagerDuty are tested in Lab G; their naming is decided when they pass.)
 *
 * What counts as "presenting as supported" (precise, not a word ban):
 * - a title or subtitle (key ending in `title` / `Title`, and the card descriptions listed in
 *   CARD_SUBTITLES) names one of those providers, outside a link-format example, and
 * - the text does not say the thing is not available (an honest "not available yet" card may name
 *   what is not available).
 * A link's technical format (an Apprise scheme such as `jsons://`) may appear only as an example,
 * and the text must say so. No example link uses plain `json://`, `xml://`, `form://` or `http://`:
 * the chat sender is moving to HTTPS-only links (W9-5) and the console must not teach plain HTTP.
 */

const SRC = join(dirname(fileURLToPath(import.meta.url)), '..')
const allModules = import.meta.glob('./locales/*/*.json', { eager: true })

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

/** @type {{ lang: string, ns: string, key: string, value: string }[]} */
const ROWS = []
/** @type {Record<string, Record<string, Record<string, unknown>>>} */
const BY_LANG = {}
for (const [path, mod] of Object.entries(allModules)) {
  const m = path.match(/^\.\/locales\/([^/]+)\/([^/]+)\.json$/)
  if (!m) continue
  const values = flat(/** @type {{ default: object }} */ (mod).default)
  BY_LANG[m[1]] ??= {}
  BY_LANG[m[1]][m[2]] = values
  for (const [key, value] of Object.entries(values)) {
    if (typeof value === 'string') ROWS.push({ lang: m[1], ns: m[2], key, value })
  }
}

/** A value in `lang`, falling back to en-US the way the console does. */
function tr(lang, ns, key) {
  const v = BY_LANG[lang]?.[ns]?.[key]
  return typeof v === 'string' ? v : BY_LANG['en-US']?.[ns]?.[key]
}

/** Apprise-style link tokens (`scheme://…`, up to a space or a list separator). */
const LINK = /\b[a-z][a-z0-9+.-]*:\/\/[^\s,،;)]*/g
const PLAIN_HTTP_SCHEME = /^(json|xml|form|http):\/\//
const NON_LATIN = /[؀-ۿ぀-ヿ一-鿿]/

/** The untested providers, each with a precise detector (word boundaries, case-sensitive). */
const PROVIDERS = {
  Slack: (s) => /\bSlack\b/.test(s),
  // "Teams" is also the plain English word for groups ("Teams" column). It counts as the product when
  // written "Microsoft Teams" / "MS Teams", next to another chat word, or inside non-Latin text.
  Teams: (s) =>
    /\b(?:Microsoft|MS) ?Teams\b/.test(s) ||
    (/\bTeams\b/.test(s) &&
      (/Slack|Telegram|Google Chat|webhook|workflow|chat|channel|canal|canaux|discussion|دردشة|قناة|قنوات/i.test(s) ||
        NON_LATIN.test(s))),
  Telegram: (s) => /\bTelegram\b/.test(s),
  'Google Chat': (s) => /\bGoogle Chat\b/.test(s),
  'Microsoft 365': (s) => /\bMicrosoft 365\b|\bM365\b|\bOffice ?365\b/.test(s),
  // Portuguese "Entra em vigor" (takes effect) is not the product.
  Entra: (s) => /\bMicrosoft Entra\b|\bEntra ID\b|\bAzure AD\b|\bEntra\b(?=\s*(?:tenant|ID\b|\)|$))/.test(s),
  Google: (s) => /\bGoogle\b/.test(s),
}

function providersIn(value) {
  const text = value.replace(LINK, ' ')
  return Object.entries(PROVIDERS)
    .filter(([, hit]) => hit(text))
    .map(([name]) => name)
}

const NOT_AVAILABLE =
  /not (?:yet )?available|not available yet|not offered|pas encore disponible|pas disponible|non disponible|غير متاح|غير متوفر|nicht verfügbar|noch nicht|no disponible|aún no|não disponível|ainda não|利用できません|不可用|尚未/i

/** Marks a value as giving examples ("e.g.", "for example", "exemple", "مثال"…). */
const EXAMPLE_MARK =
  /\be\.g\.|\bexamples?\b|\bpar ex\.|\bexemples?\b|مثل|مثال|أمثلة|\bz\. ?B\.|\bBeispiel|\bp\. ?ej\.|\bejemplo|\bpor exemplo|例/i

/** Card descriptions shown as the subtitle of a notification card (CardDescription). */
const CARD_SUBTITLES = new Set([
  'system:mailSettings.chatHint',
  'system:mailSettings.snmpHint',
  'system:mailSettings.testHint',
  'system:mailSettings.m365Unavailable',
])

function isTitleOrSubtitle(ns, key) {
  return /title$/i.test(key.split('.').pop() || '') || CARD_SUBTITLES.has(`${ns}:${key}`)
}

/**
 * Reviewed titles that name a provider and are not a support claim. Each entry carries its reason
 * and a check that keeps it honest; a stale entry fails.
 */
const REVIEWED = {
  'system:mailSettings.m365Title': {
    reason: 'the "not yet available" Microsoft 365 card (M365Sync.jsx) has no controls; its subtitle says so',
    holds: (lang) => NOT_AVAILABLE.test(tr(lang, 'system', 'mailSettings.m365Unavailable') || ''),
  },
  'apps:saasPosture.title': {
    reason:
      'SaaS Data Posture (roadmap ff_23, behind FF_SAAS_POSTURE) reads Microsoft 365 file shares: a data source, not a chat, paging, mail or sign-in provider',
    holds: (lang) => typeof tr(lang, 'apps', 'saasPosture.badgeOff') === 'string',
  },
  'apps:saasPosture.subtitle': {
    reason: 'same page as saasPosture.title',
    holds: (lang) => typeof tr(lang, 'apps', 'saasPosture.badgeOff') === 'string',
  },
}

describe('W9 texts round 2: no untested provider is named as supported (B-173)', () => {
  it('scans every locale file of the 8 languages', () => {
    expect(Object.keys(BY_LANG).sort()).toEqual(['ar-SA', 'de-DE', 'en-US', 'es-ES', 'fr-FR', 'ja-JP', 'pt-BR', 'zh-Hans'])
    expect(Object.keys(allModules).length).toBeGreaterThanOrEqual(8 * 10)
  })

  it('the detector is precise: it finds product names, not ordinary words', () => {
    expect(providersIn('Chat channels (Teams, Slack, webhook)')).toEqual(['Slack', 'Teams'])
    expect(providersIn('قنوات الدردشة (Teams وSlack وwebhook)')).toEqual(['Slack', 'Teams'])
    expect(providersIn('through your own mail server (Microsoft 365, Exchange, Google or any SMTP relay)')).toEqual([
      'Microsoft 365',
      'Google',
    ])
    expect(providersIn('Teams')).toEqual([])
    expect(providersIn('{{groups}} teams · {{apps}} apps')).toEqual([])
    expect(providersIn('Entra em vigor no próximo início de sessão')).toEqual([])
    expect(providersIn('معرّف مستأجر Entra')).toEqual(['Entra'])
    expect(providersIn('Example of the format: jsons://chat.example.com/hooks/alerts, slack://…')).toEqual([])
  })

  it('no title or card subtitle presents Slack, Teams, Telegram, Google Chat, Microsoft 365, Entra or Google as supported', () => {
    /** @type {string[]} */
    const hits = []
    for (const { lang, ns, key, value } of ROWS) {
      if (!isTitleOrSubtitle(ns, key)) continue
      const names = providersIn(value)
      if (!names.length) continue
      if (NOT_AVAILABLE.test(value)) continue
      const reviewed = REVIEWED[`${ns}:${key}`]
      if (reviewed && reviewed.holds(lang)) continue
      hits.push(`${lang}/${ns}:${key} names ${names.join(', ')}: ${value}`)
    }
    expect(hits, hits.join('\n')).toEqual([])
  })

  it('the mail and chat cards name no untested provider anywhere (not only in titles)', () => {
    /** @type {string[]} */
    const hits = []
    for (const { lang, ns, key, value } of ROWS) {
      if (ns !== 'system' || !key.startsWith('mailSettings.')) continue
      if (key.startsWith('mailSettings.m365')) continue // the "not yet available" Microsoft 365 card, checked above
      const names = providersIn(value)
      if (names.length) hits.push(`${lang}/${key} names ${names.join(', ')}: ${value}`)
    }
    expect(hits, hits.join('\n')).toEqual([])
  })

  it('every reviewed entry exists and still holds', () => {
    /** @type {string[]} */
    const bad = []
    for (const [id, entry] of Object.entries(REVIEWED)) {
      const [ns, key] = id.split(':')
      expect(entry.reason.trim().length, `${id} has no reason`).toBeGreaterThan(0)
      if (typeof BY_LANG['en-US']?.[ns]?.[key] !== 'string') bad.push(`${id}: no such en-US key`)
      for (const lang of Object.keys(BY_LANG)) if (!entry.holds(lang)) bad.push(`${id}: check fails in ${lang}`)
    }
    expect(bad, bad.join('\n')).toEqual([])
  })

  it('a value that shows a link format says it is an example', () => {
    /** @type {string[]} */
    const hits = []
    for (const { lang, ns, key, value } of ROWS) {
      if (ns !== 'system' || !key.startsWith('mailSettings.')) continue
      if (!(value.match(LINK) || []).length) continue
      if (!EXAMPLE_MARK.test(value)) hits.push(`${lang}/${key}: ${value}`)
    }
    expect(hits, hits.join('\n')).toEqual([])
  })

  it('no example link uses plain json://, xml://, form:// or http://', () => {
    /** @type {string[]} */
    const hits = []
    for (const { lang, ns, key, value } of ROWS) {
      const examplish = EXAMPLE_MARK.test(value) || /placeholder$/i.test(key) || key.startsWith('mailSettings.')
      if (!examplish) continue
      for (const link of value.match(LINK) || []) {
        if (PLAIN_HTTP_SCHEME.test(link)) hits.push(`${lang}/${ns}:${key}: ${link}`)
      }
    }
    expect(hits, hits.join('\n')).toEqual([])
  })

  it('the chat card example is the HTTPS webhook form (jsons://) in en-US, fr-FR and ar-SA', () => {
    for (const lang of ['en-US', 'fr-FR', 'ar-SA']) {
      const hint = String(BY_LANG[lang].system['mailSettings.chatHint'])
      expect(hint, lang).toMatch(/jsons:\/\/\S+/)
    }
  })
})

describe('W9 texts round 2: the cards themselves (fallbacks and placeholders)', () => {
  const FILES = [
    'features/system/settings/ChatChannels.jsx',
    'features/system/settings/EmailPanel.jsx',
    // W9-5 phase 2: the PagerDuty card (alert service) is a notification card too.
    'features/system/settings/PagerDutyCard.jsx',
  ]

  /** Source text without comments, so a code comment is not a user-facing text. */
  function code(rel) {
    return readFileSync(join(SRC, rel), 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/^\s*\/\/.*$/gm, '')
  }

  it.each(FILES)('%s: no string names an untested provider, no placeholder is a plain-HTTP or provider link', (rel) => {
    const text = code(rel)
    const strings = [...text.matchAll(/'([^'\n]*)'|"([^"\n]*)"/g)].map((m) => m[1] ?? m[2])
    const named = strings.filter((s) => providersIn(s).length)
    expect(named, named.join('\n')).toEqual([])
    const placeholders = [...text.matchAll(/placeholder="([^"]*)"/g)].map((m) => m[1])
    for (const p of placeholders) {
      expect(p, rel).not.toMatch(PLAIN_HTTP_SCHEME)
      expect(p, rel).not.toMatch(/^(slack|msteams|tgram|gchat|discord|workflows?):\/\//)
      expect(p, rel).not.toMatch(/office365|outlook|gmail|google/i)
    }
  })

  it('the English fallbacks in the cards equal the en-US values', () => {
    /** @type {string[]} */
    const drift = []
    for (const rel of FILES) {
      for (const m of code(rel).matchAll(/t\(\s*'(mailSettings\.[A-Za-z0-9.]+)',\s*'([^']*)'/g)) {
        const en = BY_LANG['en-US'].system[m[1]]
        if (en !== m[2]) drift.push(`${rel}: ${m[1]} fallback "${m[2]}" vs en-US "${en}"`)
      }
    }
    expect(drift, drift.join('\n')).toEqual([])
  })
})
