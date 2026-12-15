import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import { DEFAULT_LOCALE, LOCALE_CODES, localeMeta, normalizeLocale } from './locales.js'

/** Domain namespaces. `translation` is a deep merge so existing t('a.b') calls keep working. */
export const I18N_NAMESPACES = [
  'common',
  'overview',
  'views',
  'protect',
  'people',
  'apps',
  'investigate',
  'dataleaks',
  'reports',
  'system',
  'setup',
  'computers',
  'advanced',
  'ai',
]

const localeModules = import.meta.glob('./locales/*/*.json', { eager: true })

/**
 * @param {Record<string, unknown>} target
 * @param {Record<string, unknown>} source
 */
function cloneLocale(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    /** @type {Record<string, unknown>} */
    const copy = {}
    for (const key of Object.keys(value)) copy[key] = cloneLocale(value[key])
    return copy
  }
  return value
}

export function deepMergeLocales(target, source) {
  for (const key of Object.keys(source)) {
    const value = source[key]
    const current = target[key]
    if (
      value &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      current &&
      typeof current === 'object' &&
      !Array.isArray(current)
    ) {
      deepMergeLocales(/** @type {Record<string, unknown>} */ (current), /** @type {Record<string, unknown>} */ (value))
    } else {
      target[key] = cloneLocale(value)
    }
  }
  return target
}

/** @type {Record<string, Record<string, Record<string, unknown>>>} */
const resources = {}

for (const [file, mod] of Object.entries(localeModules)) {
  const match = file.match(/\.\/locales\/([^/]+)\/([^/]+)\.json$/)
  if (!match) continue
  const [, lang, ns] = match
  resources[lang] ??= {}
  resources[lang][ns] = /** @type {{ default: Record<string, unknown> }} */ (mod).default
}

for (const lang of Object.keys(resources)) {
  /** @type {Record<string, unknown>} */
  const merged = {}
  for (const ns of I18N_NAMESPACES) {
    if (resources[lang][ns]) deepMergeLocales(merged, resources[lang][ns])
  }
  resources[lang].translation = merged
}

const STORAGE_KEY = 'swg-ui-locale'

function storedLocale() {
  try {
    const v = localStorage.getItem(STORAGE_KEY)
    if (v) return normalizeLocale(v)
  } catch {
    /* private browsing */
  }
  return DEFAULT_LOCALE
}

i18n.use(initReactI18next).init({
  resources,
  lng: storedLocale(),
  fallbackLng: DEFAULT_LOCALE,
  supportedLngs: LOCALE_CODES,
  ns: ['translation', ...I18N_NAMESPACES],
  defaultNS: 'translation',
  fallbackNS: I18N_NAMESPACES,
  nonExplicitSupportedLngs: false,
  load: 'currentOnly',
  lowerCaseLng: false,
  interpolation: { escapeValue: false },
  react: { useSuspense: false },
})

/** Set `<html lang>` and `dir` from the active locale. Arabic (ar-SA) is right to left. */
export function applyDocumentLocale(code) {
  if (typeof document === 'undefined') return
  const meta = localeMeta(code)
  document.documentElement.lang = meta.code
  document.documentElement.dir = meta.dir
}

/** @param {string} code */
export async function setAppLocale(code) {
  const next = normalizeLocale(code)
  if (!LOCALE_CODES.includes(next)) return
  await i18n.changeLanguage(next)
  try {
    localStorage.setItem(STORAGE_KEY, next)
  } catch {
    /* ignore */
  }
  applyDocumentLocale(next)
}

i18n.on('languageChanged', (lng) => {
  applyDocumentLocale(lng)
})

applyDocumentLocale(normalizeLocale(i18n.language))

export { STORAGE_KEY, normalizeLocale, localeMeta }
export default i18n
