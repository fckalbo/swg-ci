/**
 * Map traffic row ``decided_by`` (preferred) to plain-language "why".
 * Never infer AI from a score alone (F-091).
 * @param {Record<string, unknown> | null | undefined} row
 * @param {(key: string, opts?: Record<string, unknown>) => string} t
 */
export function plainTrafficWhy(row, t) {
  const decided = String(row?.decided_by || '').trim()
  const pack = String(row?.pack_name || row?.category_pack || '').trim()
  const category = String(row?.category || row?.category_name || '').trim()
  const scoreRaw = row?.final_score ?? row?.score
  const score =
    scoreRaw != null && scoreRaw !== '' && Number.isFinite(Number(scoreRaw))
      ? Number(scoreRaw)
      : null
  const aiUsed = row?.ai_used === true || row?.ai_used === 'true' || row?.ai_used === 1

  const byDecided = {
    block_list: () => t('activity.why.blockList'),
    allow_list: () => t('activity.why.allowList'),
    allow_bloom: () => t('activity.why.allowBloom'),
    suffix_allow: () => t('activity.why.suffixAllow'),
    override: () => t('activity.why.override'),
    category: () => t('activity.why.category', { name: category || t('activity.why.categoryGeneric') }),
    sector_pack: () => t('activity.why.sectorPack', { name: pack || t('activity.why.packGeneric') }),
    ai: () => {
      const label = t('activity.why.aiGeneric')
      if (aiUsed && score != null) return t('activity.why.aiScore', { label, score: score.toFixed(2) })
      return label
    },
    default_allow: () => t('activity.why.allowDefault'),
    default_block: () => t('activity.why.blockDefault'),
    // W2-PF10 (finding 21): the connection policy allows (inspected or not) as well as refuses.
    connect_policy: () => {
      const verdict = String(row?.action || row?.verdict || '').toLowerCase()
      if (verdict.startsWith('block')) return t('activity.why.connectPolicy')
      const why = String(row?.reason || '').toLowerCase()
      if (why.includes('whitelist') || why.includes('allowlist')) return t('activity.why.allowList')
      return t('activity.why.connectAllowed')
    },
    port_refused: () => t('activity.why.portRefused'),
    degraded: () => t('activity.why.degraded'),
    // A verdict the gateway answered from its cache repeats why it was decided the first time.
    l2_cache: () => {
      const source = String(row?.cached_from || '').trim()
      if (source && source !== 'l2_cache' && byDecided[source]) {
        return t('activity.why.cached', { why: byDecided[source]() })
      }
      return t('activity.why.cachedUnknown')
    },
  }
  if (decided && byDecided[decided]) return byDecided[decided]()

  // Legacy rows without decided_by: map explicit reason strings only — never a bare score.
  const reason = String(row?.reason || '').trim().toLowerCase()
  if (reason === 'whitelist' || reason === 'allowlist') return t('activity.why.allowList')
  if (reason === 'blocklist' || reason === 'blocklisted') return t('activity.why.blockList')
  if (reason === 'suffix_allow') return t('activity.why.suffixAllow')
  if (reason.includes('override')) return t('activity.why.override')
  if (reason.includes('category') || category) {
    return t('activity.why.category', { name: category || t('activity.why.categoryGeneric') })
  }
  if (reason.includes('pack') || pack) {
    return t('activity.why.sectorPack', { name: pack || t('activity.why.packGeneric') })
  }
  if (aiUsed || reason.includes('triton') || reason.includes('model') || /\bml\b/.test(reason)) {
    const label = t('activity.why.aiGeneric')
    if (score != null) return t('activity.why.aiScore', { label, score: score.toFixed(2) })
    return label
  }
  if (reason) return t('activity.why.raw', { reason: row?.reason })

  const verdict = String(row?.action || row?.verdict || '').toLowerCase()
  if (verdict === 'rbi') return t('activity.why.rbi')
  if (verdict.startsWith('block')) return t('activity.why.blockDefault')
  if (verdict === 'allow') return t('activity.why.allowDefault')
  return t('activity.why.unknown')
}
