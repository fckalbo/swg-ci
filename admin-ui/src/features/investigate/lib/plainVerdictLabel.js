/** @param {string} verdict @param {(key: string) => string} t */
export function plainVerdictLabel(verdict, t) {
  const v = (verdict || '').toLowerCase()
  if (v === 'allow') return t('verdict.allow')
  if (v === 'rbi') return t('verdict.openSafely')
  if (v.startsWith('block')) return t('verdict.block')
  return verdict || t('verdict.unknown')
}
