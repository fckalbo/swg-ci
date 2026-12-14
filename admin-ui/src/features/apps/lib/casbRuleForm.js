/** Validate hostname for cloud app rules (no scheme/path). */
export function validateRuleHost(raw) {
  const host = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/\.$/, '')
  if (!host) return { ok: false, host: '', error: 'empty' }
  if (host.includes('/') || host.includes(':') || host.includes(' ')) return { ok: false, host, error: 'invalid' }
  if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(host)) return { ok: false, host, error: 'invalid' }
  return { ok: true, host, error: null }
}

/**
 * A7 scope × decision → policy/casb/app-rule action enum.
 * @param {'uploads'|'everything'} scope
 * @param {'allow'|'block'} decision
 */
export function casbRuleAction(scope, decision) {
  if (scope === 'uploads' && decision === 'block') return 'block_download'
  if (scope === 'uploads' && decision === 'allow') return 'allow_view'
  if (scope === 'everything' && decision === 'block') return 'block'
  if (scope === 'everything' && decision === 'allow') return 'allow_view'
  return 'monitor'
}

/** UI label key under apps.rules for a stored action string. */
export function casbActionLabelKey(action) {
  const a = String(action || '').toLowerCase()
  if (a === 'monitor') return 'decisionWatch'
  if (a.includes('block')) return 'decisionBlock'
  if (a.includes('allow')) return 'decisionAllow'
  return 'decisionUnknown'
}

/** Verdict chip tone for a stored action (not team grant chips). */
export function casbActionChipTone(action) {
  const a = String(action || '').toLowerCase()
  if (a === 'monitor') return 'neutral'
  if (a.includes('block')) return 'block'
  if (a.includes('allow')) return 'allow'
  return 'neutral'
}
