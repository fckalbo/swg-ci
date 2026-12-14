/** Normalize operator input: strip scheme, paths, and whitespace. */
export function stripRuleInput(raw) {
  let v = (raw || '').trim().toLowerCase()
  if (!v) return ''
  v = v.replace(/^https?:\/\//, '')
  v = v.split('/')[0]
  v = v.split('?')[0]
  return v.replace(/\s+/g, '')
}

/** @returns {{ ok: true, value: string } | { ok: false, reason: 'empty' | 'invalid' }} */
export function validateRuleDomain(raw) {
  const value = stripRuleInput(raw)
  if (!value) return { ok: false, reason: 'empty' }
  if (value.includes('://') || raw.includes('/')) return { ok: false, reason: 'invalid' }
  if (!/^[\w.*-]+(\.[\w.*-]+)*$/.test(value) && !/^[\d.a-f:]+$/i.test(value)) {
    return { ok: false, reason: 'invalid' }
  }
  return { ok: true, value }
}

/**
 * F-193 / W2-A P3-5: a never-inspect suffix with fewer than three labels (e.g. github.io)
 * opens uninspected tunnels to every customer subdomain on that shared host.
 * @param {string} raw
 * @returns {string} warning text, or '' when no warning
 */
export function neverInspectSuffixWarning(raw) {
  const check = validateRuleDomain(raw)
  if (!check.ok) return ''
  const labels = check.value.split('.').filter(Boolean)
  if (labels.length >= 3) return ''
  if (labels.length < 2) return ''
  return (
    `Risk: "${check.value}" is a shared-hosting suffix (fewer than three labels). ` +
    `Adding it to never-inspect opens an uninspected tunnel to every customer subdomain ` +
    `(for example *.${check.value}). Prefer a three-label suffix such as docs.${check.value}.`
  )
}
