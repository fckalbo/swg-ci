/**
 * ar-SA key parity with Arabic plural forms (CTO ruling W8 SLICE 13 COMMIT).
 *
 * Arabic has six CLDR plural forms where English has two, so ar-SA cannot have the exact en key set
 * once a key is pluralised. The rule stays as strict as plain equality:
 *  - plural bases come from en only, never from ar;
 *  - an en base with `_one` / `_other` must appear in ar as exactly the six forms;
 *  - an unsuffixed en key whose text holds {{count}} keeps its unsuffixed ar key (the fallback), and ar
 *    may add all six forms for it, never only some;
 *  - every other ar key must exist in en, and every en key must exist in ar.
 * A key whose name merely ends in a form word (e.g. `too_many`) and exists in en is an ordinary key.
 */
export const AR_PLURAL_FORMS = ['zero', 'one', 'two', 'few', 'many', 'other']
const EN_FORMS = ['one', 'other']
const COUNT = /\{\{\s*count\s*\}\}/

function splitForm(key, forms) {
  const m = key.match(/^(.*\.[^.]+|[^.]+)_([a-z]+)$/)
  if (!m || !forms.includes(m[2])) return null
  return { base: m[1], form: m[2] }
}

/**
 * @param {Record<string, string>} en flat en-US keys
 * @param {Record<string, string>} ar flat ar-SA keys
 * @returns {{ missing: string[], extra: string[] }}
 */
export function arPluralParity(en, ar) {
  const enKeys = new Set(Object.keys(en))
  const arKeys = new Set(Object.keys(ar))
  const suffixedBases = new Set()
  for (const k of enKeys) {
    const s = splitForm(k, EN_FORMS)
    if (s) suffixedBases.add(s.base)
  }
  const required = new Set()
  for (const k of enKeys) {
    const s = splitForm(k, EN_FORMS)
    if (s && suffixedBases.has(s.base)) continue
    required.add(k)
  }
  for (const b of suffixedBases) for (const f of AR_PLURAL_FORMS) required.add(`${b}_${f}`)

  const countBases = [...enKeys].filter((k) => !splitForm(k, EN_FORMS) && COUNT.test(String(en[k])))
  const optional = new Set()
  const missing = [...required].filter((k) => !arKeys.has(k))
  for (const b of countBases) {
    const forms = AR_PLURAL_FORMS.map((f) => `${b}_${f}`).filter((k) => !enKeys.has(k))
    const present = forms.filter((k) => arKeys.has(k))
    forms.forEach((k) => optional.add(k))
    if (present.length > 0 && present.length < forms.length) {
      missing.push(...forms.filter((k) => !arKeys.has(k)))
    }
  }
  const extra = [...arKeys].filter((k) => !required.has(k) && !optional.has(k))
  return { missing: missing.sort(), extra: extra.sort() }
}

/** A natural Arabic negative sentence (لا / لن / لم / ليس / ليست), for the _zero rule. */
export const AR_NEGATIVE = /(^|[\s«(])(لا|لن|لم|ليس|ليست)(?=[\s»)،.]|$)/
const NAME = /\{\{(\w+)\}\}/g
const names = (s) => [...String(s).matchAll(NAME)].map((m) => m[1]).sort()
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i])

/**
 * ar-SA placeholders against en (CTO ruling W8 SLICE 13 TEST CHANGES, P2). Every ar value keeps
 * exactly the en placeholders, with one exception from the D4/D5 count ruling: {{count}} may be
 * dropped in _one and _two, and in _zero only when the form is a natural negative sentence.
 * ar never adds a placeholder. Missing keys are the parity check's job and are skipped here.
 * @param {Record<string, string>} en flat en-US keys
 * @param {Record<string, string>} ar flat ar-SA keys
 * @returns {string[]} one line per problem
 */
export function arPlaceholderProblems(en, ar) {
  const problems = []
  const bases = new Set()
  for (const k of Object.keys(en)) {
    const s = splitForm(k, EN_FORMS)
    if (s) bases.add(s.base)
  }
  const check = (key, form, want) => {
    const v = ar[key]
    if (v === undefined) return
    const got = names(v)
    const drop = form === 'one' || form === 'two' || (form === 'zero' && AR_NEGATIVE.test(v))
    const expected = drop && !got.includes('count') ? want.filter((n) => n !== 'count') : want
    if (!same(got, expected)) problems.push(`${key}: has {{${got.join('}},{{')}}} where en needs {{${expected.join('}},{{')}}}`)
  }
  for (const k of Object.keys(en)) {
    const s = splitForm(k, EN_FORMS)
    if (s && bases.has(s.base)) continue
    check(k, null, names(en[k]))
    for (const f of AR_PLURAL_FORMS) if (!(`${k}_${f}` in en)) check(`${k}_${f}`, f, names(en[k]))
  }
  for (const b of bases) {
    for (const f of AR_PLURAL_FORMS) {
      const src = en[`${b}_${f}`] ?? en[`${b}_other`] ?? en[`${b}_one`]
      check(`${b}_${f}`, f, names(src))
    }
  }
  return problems.sort()
}
