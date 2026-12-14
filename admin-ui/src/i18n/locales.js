/** Supported admin console locales — v2 launch set (8 languages).
 * `partial: true` = design Y11: English where a text is missing (F-051).
 */
export const SUPPORTED_LOCALES = [
  { code: 'en-US', label: 'English (US)', native: 'English (US)', dir: 'ltr', flag: '🇺🇸', partial: false },
  { code: 'ar-SA', label: 'Arabic', native: 'العربية', dir: 'rtl', flag: '🇸🇦', partial: false },
  { code: 'fr-FR', label: 'French', native: 'Français', dir: 'ltr', flag: '🇫🇷', partial: false },
  { code: 'de-DE', label: 'German', native: 'Deutsch', dir: 'ltr', flag: '🇩🇪', partial: true },
  { code: 'es-ES', label: 'Spanish', native: 'Español', dir: 'ltr', flag: '🇪🇸', partial: true },
  { code: 'pt-BR', label: 'Portuguese', native: 'Português (BR)', dir: 'ltr', flag: '🇧🇷', partial: true },
  { code: 'ja-JP', label: 'Japanese', native: '日本語', dir: 'ltr', flag: '🇯🇵', partial: true },
  { code: 'zh-Hans', label: 'Chinese', native: '简体中文', dir: 'ltr', flag: '🇨🇳', partial: true },
]

export const LOCALE_CODES = SUPPORTED_LOCALES.map((l) => l.code)

export const DEFAULT_LOCALE = 'en-US'

/** Map i18next language tag to a supported locale code. */
export function normalizeLocale(code) {
  if (!code || typeof code !== 'string') return DEFAULT_LOCALE
  if (LOCALE_CODES.includes(code)) return code
  const lower = code.toLowerCase()
  const exact = LOCALE_CODES.find((c) => c.toLowerCase() === lower)
  if (exact) return exact
  const base = lower.split('-')[0]
  if (base === 'ar') return 'ar-SA'
  if (base === 'zh') return 'zh-Hans'
  if (base === 'pt') return 'pt-BR'
  const byBase = LOCALE_CODES.find((c) => c.toLowerCase().startsWith(`${base}-`) || c.toLowerCase() === base)
  return byBase ?? DEFAULT_LOCALE
}

/** @param {string} code */
export function localeMeta(code) {
  return SUPPORTED_LOCALES.find((l) => l.code === normalizeLocale(code)) ?? SUPPORTED_LOCALES[0]
}
