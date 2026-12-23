/**
 * ar-SA values that have no Arabic letter and equal fr-FR (and differ from en-US), but are not French.
 *
 * Guarded by ar-not-french.test.js: every entry must still exist with exactly this value, and the list
 * holds at most 4 entries, so it cannot grow into a place to hide French text (I18N-AR-FRENCH, W9-0).
 */
export const AR_NOT_FRENCH_ALLOWLIST = Object.freeze([
  {
    ns: 'common',
    key: 'nav.rbi',
    value: 'RBI',
    reason: 'Acronym (remote browser isolation), written the same in every language.',
  },
  {
    ns: 'people',
    key: 'windowsAgent.title',
    value: 'Windows agent download',
    reason: 'English, not French (separate finding I18N-AR-ENGLISH); no file in admin-ui/src uses it.',
  },
  {
    ns: 'people',
    key: 'windowsAgent.subtitle',
    value: 'Download the packaged SWG Agent installer for corporate Windows PCs.',
    reason: 'English, not French (separate finding I18N-AR-ENGLISH); no file in admin-ui/src uses it.',
  },
  {
    ns: 'people',
    key: 'windowsAgent.stepEnroll',
    value: 'Generate an enrollment code on the Endpoints page, then run Enroll-SWG-Agent.bat with that code.',
    reason: 'English, not French (separate finding I18N-AR-ENGLISH); no file in admin-ui/src uses it.',
  },
])

/** Largest size the allowlist may reach. Raising it is a CTO decision. */
export const AR_NOT_FRENCH_ALLOWLIST_MAX = 4
