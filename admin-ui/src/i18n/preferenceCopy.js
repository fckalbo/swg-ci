/**
 * Preferences copy owned by W3-C4 (`common` locale). Kept out of
 * `features/system/**` so system.json locale-parity does not require those keys.
 */

/** @param {import('i18next').TFunction} t */
export function preferencesConsoleDescription(t) {
  return t('preferences.consoleDescription', { ns: 'common' })
}

/** @param {import('i18next').TFunction} t */
export function preferencesLanguagePartialBadge(t) {
  return t('preferences.languagePartialBadge', { ns: 'common' })
}

/** @param {import('i18next').TFunction} t */
export function preferencesLanguagePartialNote(t) {
  return t('preferences.languagePartialNote', { ns: 'common' })
}
