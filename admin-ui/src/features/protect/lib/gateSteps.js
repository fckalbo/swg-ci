/**
 * Map admin canary / appeal inspect payload to four gate steps for GatePassage.
 * @param {Record<string, unknown> | null | undefined} payload
 * @param {(key: string, opts?: Record<string, unknown>) => string} t
 */
export function gateStepsFromCanary(payload, t) {
  const verdict = String(payload?.verdict || '').toLowerCase()
  const reason = String(payload?.reason || '').toLowerCase()
  const decidedBy = String(payload?.decided_by || '').toLowerCase()
  const timeout = Boolean(payload?.triton_timeout)
  const override = payload?.override

  let lists = 'passed'
  if (reason.includes('whitelist') || reason.includes('allowlist') || decidedBy === 'allow_list') lists = 'decided-allow'
  if (reason.includes('blocklist') || decidedBy === 'block_list' || decidedBy === 'blocklist') lists = 'decided-block'

  let categories = timeout ? 'timeout' : 'passed'
  if (reason.includes('category')) categories = 'decided-block'

  const wouldAiCheck =
    decidedBy === 'would_be_checked_by_ai' ||
    verdict === 'would_be_checked_by_ai' ||
    reason === 'would_be_checked_by_ai'

  let ai = 'passed'
  if (timeout) ai = 'timeout'
  else if (wouldAiCheck) ai = 'skipped'
  else if (reason.includes('triton') || reason.includes('model') || typeof payload?.score === 'number') {
    if (verdict.startsWith('block')) ai = 'decided-block'
    else if (verdict === 'allow') ai = 'decided-allow'
    else if (verdict === 'rbi') ai = 'decided-block'
  }

  let final = 'verdict-allow'
  if (verdict.startsWith('block')) final = 'verdict-block'
  else if (verdict === 'rbi') final = 'verdict-safe'
  else if (wouldAiCheck) final = 'skipped'
  if (timeout && verdict === 'allow') final = 'verdict-allow'

  if (override === 'allow') lists = 'decided-allow'
  if (override === 'block') lists = 'decided-block'

  return [
    { variant: lists, label: t('gate.lists'), note: t('gate.listsNote') },
    { variant: categories, label: t('gate.categories'), note: t('gate.categoriesNote') },
    { variant: ai, label: t('gate.ai'), note: timeout ? t('gate.aiTimeout') : t('gate.aiNote') },
    {
      variant: final,
      label: t('gate.verdict'),
      note: plainVerdictLabel(verdict, t),
    },
  ]
}

/** @param {string} verdict @param {(key: string) => string} t */
export function plainVerdictLabel(verdict, t) {
  const v = (verdict || '').toLowerCase()
  if (v === 'allow') return t('verdict.allow')
  if (v === 'rbi') return t('verdict.openSafely')
  if (v.startsWith('block')) return t('verdict.block')
  if (v === 'would_be_checked_by_ai') return t('testSite.decidedBy.would_be_checked_by_ai')
  return verdict || t('verdict.unknown')
}
