/**
 * fr-FR key parity with French plural forms (draft for CTO ruling W8 SLICE 14 ROUND 3, option A).
 *
 * French reads the singular at 0 and 1, so a key that reads right at 1 in English ("1 min left")
 * can read wrong in French. fr-FR may then add plural forms for one en key. The rule stays as strict
 * as plain equality otherwise:
 *  - every en key must exist in fr (the unsuffixed base stays, as the fallback);
 *  - fr may add `<base>_one` and `<base>_other`, both or neither, only when en has `<base>`
 *    unsuffixed, en has no form of it, the en text holds {{count}}, and fr keeps `<base>`;
 *  - every other fr key must exist in en.
 */
const COUNT = /\{\{\s*count\s*\}\}/

/**
 * @param {Record<string, string>} en flat en-US keys
 * @param {Record<string, string>} fr flat fr-FR keys
 * @returns {{ missing: string[], extra: string[] }}
 */
export function frPluralParity(en, fr) {
  const missing = Object.keys(en).filter((k) => !(k in fr)).sort()
  const extra = []
  for (const k of Object.keys(fr)) {
    if (k in en) continue
    const m = k.match(/^(.+)_(one|other)$/)
    const base = m?.[1]
    const pairOk =
      base &&
      typeof en[base] === 'string' &&
      base in fr &&
      COUNT.test(en[base]) &&
      !(`${base}_one` in en) &&
      !(`${base}_other` in en) &&
      `${base}_one` in fr &&
      `${base}_other` in fr
    if (!pairOk) extra.push(k)
  }
  return { missing, extra: extra.sort() }
}
