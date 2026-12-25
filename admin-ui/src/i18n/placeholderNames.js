/**
 * Placeholder names in a translation (CTO FINDING W8-I18N-PLACEHOLDER-TRANSLATED).
 * i18next fills {{name}} only when the name matches what the code passes, so a translated name
 * («{{صفحة}}», «{{fichier}}») shows raw on the page. Every translated value may use only the
 * placeholder names its en value has, and every name must be ASCII. This holds for every locale
 * (FINDING W8-I18N-PLACEHOLDER-TRANSLATED-OTHER).
 * Plural forms (_zero … _other) are checked against en's form of the same base.
 */
const PH = /\{\{\s*([^}]*?)\s*\}\}/g
const FORM = /_(zero|one|two|few|many|other)$/
const ASCII_NAME = /^[A-Za-z_][\w.]*$/

/** @param {unknown} obj @param {string} [p] @returns {Record<string, string>} */
export function flatStrings(obj, p = '') {
  const out = {}
  for (const [k, v] of Object.entries(obj || {})) {
    const q = p ? `${p}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flatStrings(v, q))
    else if (typeof v === 'string') out[q] = v
  }
  return out
}

const names = (s) => [...String(s).matchAll(PH)].map((m) => m[1].split(',')[0].trim())

/**
 * @param {Record<string, string>} en flat en-US strings
 * @param {Record<string, string>} other flat fr-FR or ar-SA strings
 * @returns {string[]} one line per problem
 */
export function placeholderNameProblems(en, other) {
  const problems = []
  for (const [key, value] of Object.entries(other)) {
    const base = key.replace(FORM, '')
    const enValue = en[key] ?? en[`${base}_other`] ?? en[`${base}_one`] ?? en[base]
    if (enValue === undefined) continue
    const allowed = new Set(names(enValue))
    for (const n of names(value)) {
      if (!ASCII_NAME.test(n)) problems.push(`${key}: {{${n}}} is not an ASCII name`)
      else if (!allowed.has(n)) problems.push(`${key}: {{${n}}} is not in en`)
    }
  }
  return problems.sort()
}
